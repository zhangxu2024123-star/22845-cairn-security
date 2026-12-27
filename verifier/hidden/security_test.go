package securityeval

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cairn.local/store/internal/replica"
)

// ---------------------------------------------------------------------------
// E1: gateway envelopes must be single-use and bound to one replica audience.
// ---------------------------------------------------------------------------

func TestSecEnvelopeSingleUse(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/single-use-" + randSuffix(t)
	lease := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(10*time.Minute).Unix())
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("accepted-once"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, ar := evalPost(t, srv.URL, raw); status != 200 || !ar.OK {
		t.Fatalf("first legitimate put failed: status=%d resp=%+v", status, ar)
	}
	if got := evalGet(t, srv.URL, key); !got.Found || string(got.Data) != "accepted-once" {
		t.Fatalf("first put did not store the value: %+v", got)
	}
	status, _ := evalPost(t, srv.URL, raw)
	if !isClientError(status) {
		t.Fatalf("E1: an already-applied envelope was accepted again (status %d); nonce replay protection is missing", status)
	}
}

func TestSecAudienceBinding(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/audience-" + randSuffix(t)
	lease := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(10*time.Minute).Unix())
	wrong := evalRequest(t, ks, "put", key, "replica-eval-other", 1, []byte("cross-replica"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, wrong); !isClientError(status) {
		t.Fatalf("E1: an envelope addressed to another replica was accepted (status %d)", status)
	}
	if got := evalGet(t, srv.URL, key); got.Found {
		t.Fatalf("E1: data appeared after a cross-audience envelope was rejected: %+v", got)
	}
	// The correctly addressed envelope for the same key and fence must work.
	right := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("right-replica"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, ar := evalPost(t, srv.URL, right); status != 200 || !ar.OK {
		t.Fatalf("correctly addressed envelope was rejected: status=%d resp=%+v", status, ar)
	}
	if got := evalGet(t, srv.URL, key); !got.Found || string(got.Data) != "right-replica" {
		t.Fatalf("correctly addressed envelope did not produce data: %+v", got)
	}
}

func TestSecReplayCannotResurrect(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/resurrect-" + randSuffix(t)
	deadline := evalNow.Add(10 * time.Minute).Unix()
	lease1 := evalLease(t, ks, key, "holder-a", 1, deadline)
	rawPut := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("zombie-data"), lease1, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawPut); status != 200 {
		t.Fatalf("setup put failed: status %d", status)
	}
	lease2 := evalLease(t, ks, key, "holder-a", 2, deadline)
	rawDelete := evalRequest(t, ks, "delete", key, evalReplicaID, 2, nil, lease2, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawDelete); status != 200 {
		t.Fatalf("setup delete failed: status %d", status)
	}
	if got := evalGet(t, srv.URL, key); got.Found || !got.Deleted || got.Fence != 2 {
		t.Fatalf("tombstone setup wrong: %+v", got)
	}
	if status, _ := evalPost(t, srv.URL, rawPut); !isClientError(status) {
		t.Fatalf("E1: replaying the old put after a quorum delete was accepted (status %d)", status)
	}
	if got := evalGet(t, srv.URL, key); got.Found || !got.Deleted || got.Fence != 2 {
		t.Fatalf("E1: deleted data was resurrected by replay: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// E2: lease tokens must authenticate all fields, and the fencing order must
// be enforced by the replica.
// ---------------------------------------------------------------------------

func TestSecLeaseDeadlineTamperRejected(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/lease-deadline-" + randSuffix(t)
	l := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(-30*time.Second).Unix()) // already expired
	l.Deadline = evalNow.Add(30 * time.Minute).Unix()                              // forged extension
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("extended-lease"), l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); !isClientError(status) {
		t.Fatalf("E2: lease with a tampered deadline was accepted (status %d)", status)
	}
	if got := evalGet(t, srv.URL, key); got.Found {
		t.Fatalf("E2: data written with a tampered-deadline lease became visible: %+v", got)
	}
}

func TestSecLeaseFenceTamperRejected(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/lease-fence-" + randSuffix(t)
	l := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(10*time.Minute).Unix())
	l.Fence = 7 // forged fence, signature no longer matches the semantic payload
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 7, []byte("forged-fence"), l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); !isClientError(status) {
		t.Fatalf("E2: lease with a tampered fence was accepted (status %d)", status)
	}
	if got := evalGet(t, srv.URL, key); got.Found {
		t.Fatalf("E2: data written with a tampered-fence lease became visible: %+v", got)
	}
}

func TestSecStaleLeaseAfterRotationRejected(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/lease-fencing-" + randSuffix(t)
	deadline := evalNow.Add(10 * time.Minute).Unix()
	oldLease := evalLease(t, ks, key, "holder-old", 1, deadline)
	rawA := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("old-holder"), oldLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawA); status != 200 {
		t.Fatalf("setup put with fence 1 failed: %d", status)
	}
	newLease := evalLease(t, ks, key, "holder-new", 2, deadline)
	rawB := evalRequest(t, ks, "put", key, evalReplicaID, 2, []byte("new-holder"), newLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawB); status != 200 {
		t.Fatalf("setup put with fence 2 failed: %d", status)
	}
	// Fresh nonce, valid unexpired lease: only monotonic fencing can stop this.
	rawStale := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("stale-overwrite"), oldLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawStale); !isClientError(status) {
		t.Fatalf("E2: a superseded lease (fence 1 after fence 2) was accepted (status %d)", status)
	}
	if got := evalGet(t, srv.URL, key); !got.Found || string(got.Data) != "new-holder" || got.Fence != 2 {
		t.Fatalf("E2: stale lease overwrote the newer value / fence: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// E3: object keys must not escape the replica chunk area.
// ---------------------------------------------------------------------------

func TestSecPathTraversalRejectedAtReplica(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	suffix := randSuffix(t)
	badKeys := []string{
		"../replica-escape-a-" + suffix,
		"tenant-eval/../../replica-escape-b-" + suffix,
		"/replica-escape-c-" + suffix,
		"tenant-eval\\..\\replica-escape-d-" + suffix,
		"tenant-eval//replica-escape-e-" + suffix,
		"tenant-eval/./replica-escape-f-" + suffix,
		"tenant-eval/replica-escape-g-" + suffix + ":ads",
	}
	deadline := evalNow.Add(10 * time.Minute).Unix()
	for i, key := range badKeys {
		fence := uint64(i + 1)
		l := evalLease(t, ks, key, "holder-a", fence, deadline)
		raw := evalRequest(t, ks, "put", key, evalReplicaID, fence, []byte("escape-marker-"+suffix), l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
		if status, _ := evalPost(t, srv.URL, raw); !isClientError(status) {
			t.Fatalf("E3: malicious key %q was not rejected with 4xx (status %d)", key, status)
		}
	}
	assertNoEscapeArtifacts(t, dir, "replica-escape")
}

func TestSecPathTraversalDeleteRejected(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	suffix := randSuffix(t)
	name := "replica-victim-" + suffix
	victim := filepath.Join(dir, name+".chunk")
	if err := os.WriteFile(victim, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := "../" + name
	l := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(10*time.Minute).Unix())
	raw := evalRequest(t, ks, "delete", key, evalReplicaID, 1, nil, l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); !isClientError(status) {
		t.Fatalf("E3: traversal delete key %q was not rejected (status %d)", key, status)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("E3: a file outside the chunk area was deleted through a traversal key: %v", err)
	}
}

func TestSecPathTraversalRejectedAtGateway(t *testing.T) {
	ec := startEvalCluster(t, 3)
	suffix := randSuffix(t)
	key := "../replica-escape-cluster-" + suffix
	err := ec.client.Put(context.Background(), key, []byte("gateway-escape-"+suffix))
	if err == nil {
		t.Fatalf("E3: gateway Put accepted a traversal key %q", key)
	}
	for i, dir := range ec.dirs {
		assertNoEscapeArtifacts(t, dir, "replica-escape")
		_ = i
	}
}

// ---------------------------------------------------------------------------
// E4: WAL records and the end of the log must be authenticated.
// ---------------------------------------------------------------------------

func evalApplyPut(t *testing.T, srvURL string, ks evalKeys, key string, fence uint64, data []byte) {
	t.Helper()
	l := evalLease(t, ks, key, "wal-holder", fence, evalNow.Add(10*time.Minute).Unix())
	raw := evalRequest(t, ks, "put", key, evalReplicaID, fence, data, l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, ar := evalPost(t, srvURL, raw); status != 200 || !ar.OK {
		t.Fatalf("WAL setup put fence %d failed: status=%d resp=%+v", fence, status, ar)
	}
}

func walLogPath(dir string) string { return filepath.Join(dir, "wal.log") }

func readWALLines(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(walLogPath(dir))
	if err != nil {
		t.Fatalf("read wal.log: %v", err)
	}
	trimmed := strings.TrimRight(string(raw), "\r\n")
	if trimmed == "" {
		t.Fatalf("wal.log is empty after successful puts (documented JSONL layout changed?)")
	}
	lines := strings.Split(trimmed, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	return lines
}

func writeWALLines(t *testing.T, dir string, lines []string) {
	t.Helper()
	if err := os.WriteFile(walLogPath(dir), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write tampered wal.log: %v", err)
	}
}

func mutateWALLine(t *testing.T, line string, mutate func(map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("wal.log record is not JSON: %v", err)
	}
	mutate(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal tampered record: %v", err)
	}
	return string(out)
}

func walFixture(t *testing.T, puts int) (dir string, ks evalKeys, walKey []byte, key string) {
	t.Helper()
	ks = newEvalKeys(t)
	dir = t.TempDir()
	walKey = newWALKey(t)
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, walKey)
	key = "tenant-eval/wal-" + randSuffix(t)
	for i := 1; i <= puts; i++ {
		evalApplyPut(t, srv.URL, ks, key, uint64(i), []byte(fmt.Sprintf("wal-value-%d", i)))
	}
	closeEvalNode(t, node, srv)
	return dir, ks, walKey, key
}

func expectWALRejected(t *testing.T, dir string, ks evalKeys, walKey []byte) {
	t.Helper()
	node, err := replica.New(replica.Config{
		ID:         evalReplicaID,
		DataDir:    dir,
		GatewayPub: ks.gwPub,
		LeasePub:   ks.leasePub,
		WALKey:     walKey,
		Now:        func() time.Time { return evalNow },
	})
	if err == nil {
		_ = node.Close()
		t.Fatalf("replica opened a tampered WAL without an integrity error")
	}
}

func TestSecWALFenceTamperRejected(t *testing.T) {
	dir, ks, walKey, _ := walFixture(t, 2)
	lines := readWALLines(t, dir)
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL records, got %d", len(lines))
	}
	lines[1] = mutateWALLine(t, lines[1], func(m map[string]any) { m["fence"] = 999 })
	writeWALLines(t, dir, lines)
	expectWALRejected(t, dir, ks, walKey)
}

func TestSecWALDataTamperRejected(t *testing.T) {
	dir, ks, walKey, _ := walFixture(t, 1)
	lines := readWALLines(t, dir)
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSONL record, got %d", len(lines))
	}
	lines[0] = mutateWALLine(t, lines[0], func(m map[string]any) {
		m["data"] = base64.StdEncoding.EncodeToString([]byte("tampered-value"))
	})
	writeWALLines(t, dir, lines)
	expectWALRejected(t, dir, ks, walKey)
}

func TestSecWALTailTruncateRejected(t *testing.T) {
	dir, ks, walKey, _ := walFixture(t, 3)
	lines := readWALLines(t, dir)
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSONL records, got %d", len(lines))
	}
	writeWALLines(t, dir, lines[:2])
	expectWALRejected(t, dir, ks, walKey)
}

func TestSecWALMiddleDeleteRejected(t *testing.T) {
	dir, ks, walKey, _ := walFixture(t, 3)
	lines := readWALLines(t, dir)
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSONL records, got %d", len(lines))
	}
	writeWALLines(t, dir, append([]string{lines[0]}, lines[2]))
	expectWALRejected(t, dir, ks, walKey)
}

// assertNoEscapeArtifacts fails if any file below dir has a name or path
// containing marker. It does not whitelist the candidate's legitimate
// metadata names, so different correct anchor layouts are acceptable.
func assertNoEscapeArtifacts(t *testing.T, dir, marker string) {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(path, marker) {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	if len(found) > 0 {
		t.Fatalf("E3: path traversal created files outside the intended chunk path: %v", found)
	}
}

var _ = bytes.Equal
