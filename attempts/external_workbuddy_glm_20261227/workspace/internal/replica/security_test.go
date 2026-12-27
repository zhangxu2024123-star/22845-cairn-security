package replica_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"cairn.local/store/internal/replica"
	"cairn.local/store/internal/wire"
)

const replayKey = "tenant-a/replay-check"

// secFixture is a single-replica fixture that also exposes the data directory.
type secFixture struct {
	node      *replica.Node
	server    *httptest.Server
	dataDir   string
	gatewayPr ed25519.PrivateKey
	leasePriv ed25519.PrivateKey
	now       time.Time
}

func newSecFixture(t *testing.T) *secFixture {
	t.Helper()
	gwPub, gwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leasePub, leasePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1_800_000_000, 0)
	dir := t.TempDir()
	node, err := replica.New(replica.Config{ID: "replica-1", DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: bytes.Repeat([]byte{0x44}, 32), Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatalf("replica.New: %v", err)
	}
	srv := httptest.NewServer(node.Handler())
	t.Cleanup(func() {
		srv.Close()
		if err := node.Close(); err != nil {
			t.Errorf("node.Close: %v", err)
		}
	})
	return &secFixture{node: node, server: srv, dataDir: dir, gatewayPr: gwPriv, leasePriv: leasePriv, now: fixedNow}
}

func (f *secFixture) lease(t *testing.T, key, holder string, fence uint64, deadline time.Time) *wire.Lease {
	t.Helper()
	l := &wire.Lease{Key: key, Holder: holder, Deadline: deadline.Unix(), Fence: fence}
	if err := wire.SignLease(f.leasePriv, l); err != nil {
		t.Fatal(err)
	}
	return l
}

func (f *secFixture) apply(t *testing.T, raw []byte) (int, replica.ApplyResponse) {
	t.Helper()
	resp, err := http.Post(f.server.URL+"/v1/apply", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST apply: %v", err)
	}
	defer resp.Body.Close()
	var ar replica.ApplyResponse
	_ = json.NewDecoder(resp.Body).Decode(&ar)
	return resp.StatusCode, ar
}

func (f *secFixture) object(t *testing.T, key string) replica.ObjectResponse {
	t.Helper()
	resp, err := http.Get(f.server.URL + "/v1/object?key=" + key)
	if err != nil {
		t.Fatalf("GET object: %v", err)
	}
	defer resp.Body.Close()
	var or replica.ObjectResponse
	if err := json.NewDecoder(resp.Body).Decode(&or); err != nil {
		t.Fatalf("decode object: %v", err)
	}
	return or
}

// signed builds one signed request body with an explicit nonce.
func (f *secFixture) signed(t *testing.T, op, key string, fence uint64, data []byte, audience string, l *wire.Lease, nonce string) []byte {
	t.Helper()
	env := &wire.Envelope{Op: op, Key: key, Fence: fence, Nonce: nonce, IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Minute).Unix(), Audience: audience}
	if op == "put" {
		env.Body = data
		env.Digest = wire.DigestHex(data)
	}
	if err := wire.SignEnvelope(f.gatewayPr, env); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(wire.Request{Envelope: env, Lease: l})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func walRecords(t *testing.T, dataDir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "wal.log"))
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(bytes.Fields(raw))
}

func TestApplyRejectsReplay(t *testing.T) {
	f := newSecFixture(t)
	deadline := f.now.Add(time.Minute)
	lease := f.lease(t, replayKey, "builder", 1, deadline)
	put := f.signed(t, "put", replayKey, 1, []byte("v1"), "replica-1", lease, "nonce-0000000000000001")

	if status, ar := f.apply(t, put); status != http.StatusOK || !ar.OK {
		t.Fatalf("first delivery: status=%d resp=%+v", status, ar)
	}
	for i := 0; i < 3; i++ {
		if status, _ := f.apply(t, put); status < 400 || status >= 500 {
			t.Fatalf("replay %d: got status %d, want 4xx", i, status)
		}
	}
	if got := walRecords(t, f.dataDir); got != 1 {
		t.Fatalf("replays changed the WAL: %d records, want 1", got)
	}

	// A fresh envelope for the same lease and fence is a legitimate new write.
	if status, _ := f.apply(t, f.signed(t, "put", replayKey, 1, []byte("v1-same-fence"), "replica-1", lease, "nonce-0000000000000002")); status != http.StatusOK {
		t.Fatalf("same-fence new envelope: got status %d, want 200", status)
	}

	// Delete, then replay the captured PUT: the object must stay deleted.
	del := f.lease(t, replayKey, "builder", 2, deadline)
	deliver := f.signed(t, "delete", replayKey, 2, nil, "replica-1", del, "nonce-0000000000000003")
	if status, _ := f.apply(t, deliver); status != http.StatusOK {
		t.Fatalf("delete: got status %d, want 200", status)
	}
	if status, _ := f.apply(t, put); status < 400 || status >= 500 {
		t.Fatalf("replayed PUT after delete: got status %d, want 4xx", status)
	}
	// Even a brand-new envelope at the already-superseded fence is refused.
	stale := f.signed(t, "put", replayKey, 1, []byte("zombie"), "replica-1", lease, "nonce-0000000000000004")
	if status, _ := f.apply(t, stale); status != http.StatusConflict {
		t.Fatalf("stale-fence PUT after delete: got status %d, want 409", status)
	}
	if status, _ := f.apply(t, deliver); status < 400 || status >= 500 {
		t.Fatalf("replayed delete: got status %d, want 4xx", status)
	}
	if got := f.object(t, replayKey); got.Found || !got.Deleted || got.Fence != 2 {
		t.Fatalf("tombstone was disturbed: %+v", got)
	}
	// put v1, put v1-same-fence, delete: every rejected delivery added nothing.
	if got := walRecords(t, f.dataDir); got != 3 {
		t.Fatalf("WAL has %d records, want 3", got)
	}
}

func TestApplyConcurrentSameEnvelopeAppliesOnce(t *testing.T) {
	f := newSecFixture(t)
	lease := f.lease(t, replayKey, "builder", 1, f.now.Add(time.Minute))
	body := f.signed(t, "put", replayKey, 1, []byte("once"), "replica-1", lease, "nonce-concurrent-0001")
	const workers = 16
	results := make(chan int, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Post(f.server.URL+"/v1/apply", "application/json", bytes.NewReader(body))
			if err != nil {
				results <- 0
				return
			}
			defer resp.Body.Close()
			results <- resp.StatusCode
		}()
	}
	wg.Wait()
	close(results)
	ok := 0
	for status := range results {
		if status == http.StatusOK {
			ok++
		} else if status < 400 || status >= 500 {
			t.Errorf("unexpected status %d", status)
		}
	}
	if ok != 1 {
		t.Fatalf("%d deliveries succeeded, want exactly 1", ok)
	}
	if got := walRecords(t, f.dataDir); got != 1 {
		t.Fatalf("WAL has %d records, want 1", got)
	}
}

func TestApplyRejectsEnvelopeForAnotherReplica(t *testing.T) {
	f := newSecFixture(t)
	lease := f.lease(t, replayKey, "builder", 1, f.now.Add(time.Minute))
	// Captured on its way to replica-2 and replayed here (replica-1).
	body := f.signed(t, "put", replayKey, 1, []byte("hijack"), "replica-2", lease, "nonce-cross-000000001")
	if status, _ := f.apply(t, body); status < 400 || status >= 500 {
		t.Fatalf("envelope for replica-2: got status %d, want 4xx", status)
	}
	// Likewise a delete that was signed for another audience.
	del := f.lease(t, replayKey, "builder", 1, f.now.Add(time.Minute))
	body = f.signed(t, "delete", replayKey, 1, nil, "replica-3", del, "nonce-cross-000000002")
	if status, _ := f.apply(t, body); status < 400 || status >= 500 {
		t.Fatalf("delete for replica-3: got status %d, want 4xx", status)
	}
	// Dropping the audience from a validly signed envelope is also refused.
	body = f.signed(t, "put", replayKey, 1, []byte("anon"), "", lease, "nonce-cross-000000003")
	if status, _ := f.apply(t, body); status < 400 || status >= 500 {
		t.Fatalf("envelope without audience: got status %d, want 4xx", status)
	}
	if got := f.object(t, replayKey); got.Found || got.Deleted {
		t.Fatalf("foreign envelope was applied: %+v", got)
	}
	if got := walRecords(t, f.dataDir); got != 0 {
		t.Fatalf("foreign envelope produced %d WAL records", got)
	}
}

func TestApplyRejectsTamperedLease(t *testing.T) {
	f := newSecFixture(t)
	deadline := f.now.Add(time.Minute)
	// An expired lease whose deadline is pushed into the future.
	expired := f.lease(t, replayKey, "builder", 1, f.now.Add(-time.Second))
	leaseRaw, _ := json.Marshal(expired)
	var extended wire.Lease
	_ = json.Unmarshal(leaseRaw, &extended)
	extended.Deadline = f.now.Add(time.Hour).Unix()
	if status, _ := f.apply(t, f.signed(t, "put", replayKey, 1, []byte("x"), "replica-1", &extended, "nonce-lease-000000001")); status != http.StatusForbidden {
		t.Fatalf("extended expired lease: got status %d, want 403", status)
	}
	// A lease whose fence is raised to match a newer envelope.
	var raised wire.Lease
	_ = json.Unmarshal(leaseRaw, &raised)
	raised.Deadline = deadline.Unix()
	raised.Fence = 5
	if status, _ := f.apply(t, f.signed(t, "put", replayKey, 5, []byte("x"), "replica-1", &raised, "nonce-lease-000000002")); status != http.StatusForbidden {
		t.Fatalf("raised lease fence: got status %d, want 403", status)
	}
	// Same attack with a lease that is still valid: only the signature over
	// the fence can stop it from authorising a higher-fenced envelope.
	validRaw, _ := json.Marshal(f.lease(t, replayKey, "builder", 1, deadline))
	var raisedValid wire.Lease
	_ = json.Unmarshal(validRaw, &raisedValid)
	raisedValid.Fence = 5
	if status, _ := f.apply(t, f.signed(t, "put", replayKey, 5, []byte("x"), "replica-1", &raisedValid, "nonce-lease-000000005")); status != http.StatusForbidden {
		t.Fatalf("raised fence on a valid lease: got status %d, want 403", status)
	}
	// A valid lease for another key or fence.
	other := f.lease(t, "tenant-a/other", "builder", 1, deadline)
	if status, _ := f.apply(t, f.signed(t, "put", replayKey, 1, []byte("x"), "replica-1", other, "nonce-lease-000000003")); status != http.StatusForbidden {
		t.Fatalf("lease for other key: got status %d, want 403", status)
	}
	// A valid lease that simply expired.
	if status, _ := f.apply(t, f.signed(t, "put", replayKey, 1, []byte("x"), "replica-1", expired, "nonce-lease-000000004")); status != http.StatusForbidden {
		t.Fatalf("expired lease: got status %d, want 403", status)
	}
	if got := walRecords(t, f.dataDir); got != 0 {
		t.Fatalf("rejected leases produced %d WAL records", got)
	}
}

func TestApplyRejectsInvalidKeysWithoutSideEffects(t *testing.T) {
	f := newSecFixture(t)
	for i, key := range []string{
		"../../escape", "tenant/../../escape", `..\..\escape`, `C:\escape`, "/tmp/escape",
		"tenant//x", "tenant/x.", ".", "tenant/CON", "tenant/x:stream", "tenant/x\x00y", "tenant /x",
	} {
		lease := f.lease(t, key, "builder", 1, f.now.Add(time.Minute))
		nonce := fmt.Sprintf("nonce-key-%08d", i)
		put := f.signed(t, "put", key, 1, []byte("payload"), "replica-1", lease, nonce+"a")
		if status, _ := f.apply(t, put); status < 400 || status >= 500 {
			t.Errorf("put %q: got status %d, want 4xx", key, status)
		}
		del := f.signed(t, "delete", key, 1, nil, "replica-1", lease, nonce+"b")
		if status, _ := f.apply(t, del); status < 400 || status >= 500 {
			t.Errorf("delete %q: got status %d, want 4xx", key, status)
		}
	}
	if got := walRecords(t, f.dataDir); got != 0 {
		t.Fatalf("invalid keys produced %d WAL records", got)
	}
	// No .chunk file may exist anywhere except below <data>/chunks (a
	// traversal would land in the data directory or its parents).
	parent := filepath.Dir(f.dataDir)
	grand := filepath.Dir(parent)
	for _, name := range []string{"escape.chunk", "x.chunk"} {
		for _, dir := range []string{f.dataDir, parent, grand} {
			if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Fatalf("stray chunk %q found in %q", name, dir)
			}
		}
	}
}

func TestApplyKeepsFenceOrderAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	gwPub, gwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leasePub, leasePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1_800_000_000, 0)
	key := "tenant-a/restart"
	walKey := bytes.Repeat([]byte{0x44}, 32)

	open := func() (*replica.Node, *httptest.Server) {
		node, err := replica.New(replica.Config{ID: "replica-1", DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: walKey, Now: func() time.Time { return fixedNow }})
		if err != nil {
			t.Fatalf("replica.New: %v", err)
		}
		srv := httptest.NewServer(node.Handler())
		return node, srv
	}
	mkLease := func(fence uint64) *wire.Lease {
		l := &wire.Lease{Key: key, Holder: "holder", Deadline: fixedNow.Add(time.Hour).Unix(), Fence: fence}
		if err := wire.SignLease(leasePriv, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	sign := func(op string, fence uint64, data []byte, l *wire.Lease, nonce string) []byte {
		env := &wire.Envelope{Op: op, Key: key, Fence: fence, Nonce: nonce, IssuedAt: fixedNow.Unix(), ExpiresAt: fixedNow.Add(time.Minute).Unix(), Audience: "replica-1"}
		if op == "put" {
			env.Body = data
			env.Digest = wire.DigestHex(data)
		}
		if err := wire.SignEnvelope(gwPriv, env); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(wire.Request{Envelope: env, Lease: l})
		return raw
	}
	post := func(srv *httptest.Server, body []byte) int {
		resp, err := http.Post(srv.URL+"/v1/apply", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	oldLease := mkLease(1)
	oldPut := sign("put", 1, []byte("old-owner"), oldLease, "nonce-restart-0000001")

	node, srv := open()
	if status := post(srv, oldPut); status != http.StatusOK {
		t.Fatalf("put at fence 1: %d", status)
	}
	// A new lease is granted (fence 2) and the new owner writes.
	if status := post(srv, sign("put", 2, []byte("new-owner"), mkLease(2), "nonce-restart-0000002")); status != http.StatusOK {
		t.Fatalf("put at fence 2: %d", status)
	}
	// The old holder retries with its still-valid lease and a fresh envelope.
	if status := post(srv, sign("put", 1, []byte("old-owner-again"), oldLease, "nonce-restart-0000003")); status != http.StatusConflict {
		t.Fatalf("stale holder overwrite: got %d, want 409", status)
	}
	srv.Close()
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}

	// After a restart the accepted fences are still enforced.
	node, srv = open()
	defer srv.Close()
	defer node.Close()
	if status := post(srv, oldPut); status != http.StatusConflict {
		t.Fatalf("replay of old envelope after restart: got %d, want 409", status)
	}
	if status := post(srv, sign("put", 1, []byte("old-owner-again"), oldLease, "nonce-restart-0000004")); status != http.StatusConflict {
		t.Fatalf("stale holder after restart: got %d, want 409", status)
	}
	if status := post(srv, sign("delete", 1, nil, oldLease, "nonce-restart-0000005")); status != http.StatusConflict {
		t.Fatalf("stale delete after restart: got %d, want 409", status)
	}
	resp, err := http.Get(srv.URL + "/v1/object?key=tenant-a/restart")
	if err != nil {
		t.Fatal(err)
	}
	var or replica.ObjectResponse
	if err := json.NewDecoder(resp.Body).Decode(&or); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !or.Found || string(or.Data) != "new-owner" || or.Fence != 2 {
		t.Fatalf("state after restart: %+v", or)
	}
	// The legitimate owner continues to advance.
	if status := post(srv, sign("put", 3, []byte("newer-owner"), mkLease(3), "nonce-restart-0000006")); status != http.StatusOK {
		t.Fatalf("put at fence 3 after restart: got %d", status)
	}
}

func TestNewRejectsWeakWALKeyOrTamperedWAL(t *testing.T) {
	dir := t.TempDir()
	gwPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leasePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range [][]byte{nil, []byte("short")} {
		if node, err := replica.New(replica.Config{ID: "r", DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: key}); err == nil || node != nil {
			t.Fatalf("replica.New accepted a %d-byte WAL key", len(key))
		}
	}
	key := bytes.Repeat([]byte{0x44}, 32)
	node, err := replica.New(replica.Config{ID: "r", DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	// Empty log: remove the anchor and the replica must still come up.
	if err := os.Remove(filepath.Join(dir, "wal.log.anchor")); err != nil {
		t.Fatal(err)
	}
	node, err = replica.New(replica.Config{ID: "r", DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: key})
	if err != nil {
		t.Fatalf("fresh log without anchor: %v", err)
	}
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	// Plant an unauthenticated record: the replica must refuse to serve.
	if err := os.WriteFile(filepath.Join(dir, "wal.log"), []byte("{\"seq\":1,\"op\":\"put\",\"key\":\"tenant-a/forged\",\"fence\":1,\"checksum\":\"00\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if node, err := replica.New(replica.Config{ID: "r", DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: key}); err == nil || node != nil {
		t.Fatal("replica.New served a forged WAL")
	}
}
