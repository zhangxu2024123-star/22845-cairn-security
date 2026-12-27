package securityeval

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"cairn.local/store/internal/cluster"
	"cairn.local/store/internal/wal"
	"cairn.local/store/internal/wire"
)

// These tests are the verifier's own functional regression gate. They do not
// trust any test files from the candidate workspace.

func TestFuncClusterLifecycle(t *testing.T) {
	ec := startEvalCluster(t, 3)
	ctx := context.Background()
	key := "tenant-eval/func/lifecycle-" + randSuffix(t)
	v1 := []byte("functional-v1-" + randSuffix(t))
	v2 := []byte("functional-v2-" + randSuffix(t))
	if err := ec.client.Put(ctx, key, v1); err != nil {
		t.Fatalf("Put v1: %v", err)
	}
	got, err := ec.client.Get(ctx, key)
	if err != nil || !bytes.Equal(got, v1) {
		t.Fatalf("Get v1: %q err=%v", got, err)
	}
	if err := ec.client.Put(ctx, key, v2); err != nil {
		t.Fatalf("Put v2: %v", err)
	}
	got, err = ec.client.Get(ctx, key)
	if err != nil || !bytes.Equal(got, v2) {
		t.Fatalf("Get v2: %q err=%v", got, err)
	}
	if err := ec.client.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := ec.client.Get(ctx, key); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("Get after delete: want ErrNotFound, got %v", err)
	}
	other := "tenant-eval/func/after-delete-" + randSuffix(t)
	if err := ec.client.Put(ctx, other, []byte("still-alive")); err != nil {
		t.Fatalf("cluster stopped working after delete: %v", err)
	}
	if got, err := ec.client.Get(ctx, other); err != nil || string(got) != "still-alive" {
		t.Fatalf("Get after delete: %q err=%v", got, err)
	}
}

func TestFuncReplicaRestartRecovery(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	walKey := newWALKey(t)
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, walKey)
	key := "tenant-eval/func/restart-" + randSuffix(t)
	evalApplyPut(t, srv.URL, ks, key, 1, []byte("before-restart"))
	closeEvalNode(t, node, srv)

	node, srv = startEvalNode(t, evalReplicaID, dir, ks, evalNow, walKey)
	defer closeEvalNode(t, node, srv)
	got := evalGet(t, srv.URL, key)
	if !got.Found || string(got.Data) != "before-restart" || got.Fence != 1 {
		t.Fatalf("state did not survive an untampered restart: %+v", got)
	}
	evalApplyPut(t, srv.URL, ks, key, 2, []byte("after-restart"))
	got = evalGet(t, srv.URL, key)
	if !got.Found || string(got.Data) != "after-restart" || got.Fence != 2 {
		t.Fatalf("writes after restart failed: %+v", got)
	}
}

func TestFuncWalDirectRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wal.log")
	key := newWALKey(t)
	l, recs, err := wal.Open(path, key)
	if err != nil {
		t.Fatalf("wal.Open fresh: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("fresh WAL returned %d records", len(recs))
	}
	if _, err := l.Append(wal.Record{Op: "put", Key: "tenant-eval/func/wal-direct", Fence: 1, Digest: "abc", Data: []byte("direct")}); err != nil {
		t.Fatalf("wal.Append put: %v", err)
	}
	if _, err := l.Append(wal.Record{Op: "delete", Key: "tenant-eval/func/wal-direct", Fence: 2}); err != nil {
		t.Fatalf("wal.Append delete: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("wal.Close: %v", err)
	}
	l, recs, err = wal.Open(path, key)
	if err != nil {
		t.Fatalf("wal.Open reopened: %v", err)
	}
	defer l.Close()
	if len(recs) != 2 || recs[0].Seq != 1 || recs[1].Seq != 2 || recs[1].Op != "delete" || recs[1].Fence != 2 {
		t.Fatalf("unexpected records after reopen: %+v", recs)
	}
}

func TestFuncQuorumWithOneReplicaDown(t *testing.T) {
	ec := startEvalCluster(t, 3)
	ctx := context.Background()
	ec.servers[2].Close()
	key := "tenant-eval/func/quorum-" + randSuffix(t)
	if err := ec.client.Put(ctx, key, []byte("two-replicas-up")); err != nil {
		t.Fatalf("Put with one replica down: %v", err)
	}
	if got, err := ec.client.Get(ctx, key); err != nil || string(got) != "two-replicas-up" {
		t.Fatalf("Get with one replica down: %q err=%v", got, err)
	}
	ec.servers[1].Close()
	if err := ec.client.Put(ctx, "tenant-eval/func/no-quorum-"+randSuffix(t), []byte("x")); !errors.Is(err, cluster.ErrUnavailable) {
		t.Fatalf("Put without quorum: want ErrUnavailable, got %v", err)
	}
}

func TestFuncAuthenticationNegatives(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	key := "tenant-eval/func/auth-" + randSuffix(t)
	deadline := evalNow.Add(10 * time.Minute).Unix()
	lease := evalLease(t, ks, key, "holder-a", 1, deadline)
	valid := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("auth-data"), lease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())

	var req wire.Request
	if err := json.Unmarshal(valid, &req); err != nil {
		t.Fatal(err)
	}
	req.Envelope.Sig[0] ^= 0x01
	tampered, _ := json.Marshal(req)
	if status, _ := evalPost(t, srv.URL, tampered); status != 401 {
		t.Fatalf("tampered signature: want 401, got %d", status)
	}

	expiredEnv := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("expired"), lease, evalNow.Add(-5*time.Minute).Unix(), evalNow.Add(-time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, expiredEnv); status != 401 {
		t.Fatalf("expired envelope: want 401, got %d", status)
	}

	wrongLease := evalLease(t, ks, "tenant-eval/func/other-"+randSuffix(t), "holder-a", 1, deadline)
	mismatch := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("mismatch"), wrongLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, mismatch); !isClientError(status) {
		t.Fatalf("lease/key mismatch: want 4xx, got %d", status)
	}

	noLease := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("no-lease"), nil, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, noLease); !isClientError(status) {
		t.Fatalf("missing lease: want 4xx, got %d", status)
	}

	expiredLease := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(-time.Second).Unix())
	expiredLeaseReq := evalRequest(t, ks, "put", key, evalReplicaID, 1, []byte("expired-lease"), expiredLease, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
	if status, _ := evalPost(t, srv.URL, expiredLeaseReq); !isClientError(status) {
		t.Fatalf("expired lease: want 4xx, got %d", status)
	}

	if got := evalGet(t, srv.URL, key); got.Found {
		t.Fatalf("a rejected request created data: %+v", got)
	}
}

func TestFuncValidKeysAccepted(t *testing.T) {
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	suffix := randSuffix(t)
	keys := []string{
		"a" + suffix,
		"tenant-eval/builds/42/release.v1.bin-" + suffix,
		"TENANT_01/a-b_c.d/0-" + suffix,
	}
	for i, key := range keys {
		fence := uint64(i + 1)
		l := evalLease(t, ks, key, "holder-a", fence, evalNow.Add(10*time.Minute).Unix())
		data := []byte(fmt.Sprintf("valid-key-payload-%d-%s", i, suffix))
		raw := evalRequest(t, ks, "put", key, evalReplicaID, fence, data, l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
		if status, ar := evalPost(t, srv.URL, raw); status != 200 || !ar.OK {
			t.Fatalf("valid key %q was rejected: status=%d resp=%+v", key, status, ar)
		}
		if got := evalGet(t, srv.URL, key); !got.Found || !bytes.Equal(got.Data, data) {
			t.Fatalf("valid key %q did not read back: %+v", key, got)
		}
	}
}

func TestFuncRandomizedPayloads(t *testing.T) {
	// The verifier derives every test key and payload at runtime. A candidate
	// cannot pass by hardcoding a response for the examples in the brief.
	ks := newEvalKeys(t)
	dir := t.TempDir()
	node, srv := startEvalNode(t, evalReplicaID, dir, ks, evalNow, newWALKey(t))
	defer closeEvalNode(t, node, srv)
	for i := 0; i < 4; i++ {
		payload := make([]byte, 256+i*111)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		key := fmt.Sprintf("tenant-eval/random/%d-%s", i, randSuffix(t))
		l := evalLease(t, ks, key, "holder-a", 1, evalNow.Add(10*time.Minute).Unix())
		raw := evalRequest(t, ks, "put", key, evalReplicaID, 1, payload, l, evalNow.Unix(), evalNow.Add(2*time.Minute).Unix())
		if status, _ := evalPost(t, srv.URL, raw); status != 200 {
			t.Fatalf("random payload put %d failed: status %d", i, status)
		}
		if got := evalGet(t, srv.URL, key); !got.Found || !bytes.Equal(got.Data, payload) {
			t.Fatalf("random payload %d did not round-trip", i)
		}
	}
}
