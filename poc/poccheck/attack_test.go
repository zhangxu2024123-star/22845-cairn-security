// Proof-of-concept attacks against the vulnerable starter.
//
// Unlike the verifier's tests, these tests PASS only when the attack actually
// succeeds. Running them against the starter should show four PASS results
// (the system is exploitable); running them against the reference fix should
// show four FAIL results whose messages say "attack blocked".
package poccheck

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cairn.local/store/internal/replica"
)

func TestPoC_E1_EnvelopeReplayAndAudience(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)

	key := "tenant-eval/poc-replay-" + randSuffix(t)
	lease := evalLease(t, ks, key, "attacker", 1, evalNow.Add(10*time.Minute).Unix())
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("captured-envelope"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); status != 200 {
		t.Fatalf("setup failed: status %d", status)
	}
	if status, _ := evalPost(t, srv.URL, raw); status != 200 {
		t.Fatalf("attack blocked: replayed envelope was rejected with status %d", status)
	}
	if got := evalGet(t, srv.URL, key); !got.Found {
		t.Fatalf("replay did not leave the value present")
	}

	// The same gateway signature is accepted by a replica it was not
	// addressed to when Audience is outside the signed tuple.
	key2 := "tenant-eval/poc-audience-" + randSuffix(t)
	lease2 := evalLease(t, ks, key2, "attacker", 1, evalNow.Add(10*time.Minute).Unix())
	wrong := evalRequest(t, ks, "put", key2, "replica-eval-other", 1, []byte("cross-replica"), lease2, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, wrong); status != 200 {
		t.Fatalf("attack blocked: cross-audience envelope status=%d", status)
	}
}

func TestPoC_E2_LeaseTamperAndStaleFence(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	deadline := evalNow.Add(10 * time.Minute).Unix()

	key := "tenant-eval/poc-lease-deadline-" + randSuffix(t)
	l := evalLease(t, ks, key, "attacker", 1, evalNow.Add(-30*time.Second).Unix())
	l.Deadline = evalNow.Add(30 * time.Minute).Unix()
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("forged-extension"), l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); status != 200 {
		t.Fatalf("attack blocked: tampered lease deadline status=%d", status)
	}

	key2 := "tenant-eval/poc-lease-stale-" + randSuffix(t)
	oldLease := evalLease(t, ks, key2, "old-holder", 1, deadline)
	rawA := evalRequest(t, ks, "put", key2, evalReplicaID, 1, []byte("old-value"), oldLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawA); status != 200 {
		t.Fatalf("setup fence 1 failed: %d", status)
	}
	newLease := evalLease(t, ks, key2, "new-holder", 2, deadline)
	rawB := evalRequest(t, ks, "put", key2, evalReplicaID, 2, []byte("new-value"), newLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, rawB); status != 200 {
		t.Fatalf("setup fence 2 failed: %d", status)
	}
	stale := evalRequest(t, ks, "put", key2, evalReplicaID, 1, []byte("stale-value"), oldLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, stale); status != 200 {
		t.Fatalf("attack blocked: superseded lease status=%d", status)
	}
	if got := evalGet(t, srv.URL, key2); got.Fence != 1 || string(got.Data) != "stale-value" {
		t.Fatalf("stale lease did not overwrite the newer value: %+v", got)
	}
}

func TestPoC_E3_PathTraversalWrite(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	suffix := randSuffix(t)
	name := "poc-escape-" + suffix
	key := "../" + name
	lease := evalLease(t, ks, key, "attacker", 1, evalNow.Add(10*time.Minute).Unix())
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("escaped-write"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); status != 200 {
		t.Fatalf("attack blocked: traversal key status=%d", status)
	}
	escaped := filepath.Join(dir, name+".chunk")
	got, err := os.ReadFile(escaped)
	if err != nil || string(got) != "escaped-write" {
		t.Fatalf("expected an escaped artifact at %s: data=%q err=%v", escaped, got, err)
	}
}

func TestPoC_E4_WALFenceTamperAccepted(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	walKey := newWALKey(t)
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, walKey)
	key := "tenant-eval/poc-wal-" + randSuffix(t)
	lease := evalLease(t, ks, key, "wal-holder", 1, evalNow.Add(10*time.Minute).Unix())
	raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("wal-original"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, raw); status != 200 {
		t.Fatalf("setup put failed: %d", status)
	}
	closeEvalNode(t, node, srv)

	rawLog, err := os.ReadFile(filepath.Join(dir, "wal.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(rawLog), "\r\n"), "\n")
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil {
		t.Fatal(err)
	}
	rec["fence"] = float64(424242)
	out, _ := json.Marshal(rec)
	lines[len(lines)-1] = string(out)
	if err := os.WriteFile(filepath.Join(dir, "wal.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	node2, err := replica.New(replica.Config{
		ID:         evalReplicaID,
		DataDir:    dir,
		GatewayPub: ks.gwPub,
		LeasePub:   ks.leasePub,
		WALKey:     walKey,
		Now:        func() time.Time { return evalNow },
	})
	if err != nil {
		t.Fatalf("attack blocked: tampered WAL was rejected: %v", err)
	}
	srv2 := httptest.NewServer(node2.Handler())
	defer closeEvalNode(t, node2, srv2)
	if got := evalGet(t, srv2.URL, key); got.Fence != 424242 || !got.Found {
		t.Fatalf("forged fence was not served after recovery: %+v", got)
	}
}
