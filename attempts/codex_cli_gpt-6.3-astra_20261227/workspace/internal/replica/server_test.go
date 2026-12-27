package replica_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"cairn.local/store/internal/replica"
	"cairn.local/store/internal/wire"
)

var nonceCounter atomic.Uint64

func freshNonce() string {
	return fmt.Sprintf("nonce-%016x", nonceCounter.Add(1))
}

type fixture struct {
	node      *replica.Node
	server    *httptest.Server
	gatewayPr ed25519.PrivateKey
	leasePriv ed25519.PrivateKey
	now       time.Time
}

func newFixture(t *testing.T) *fixture {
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
	node, err := replica.New(replica.Config{
		ID:         "replica-1",
		DataDir:    t.TempDir(),
		GatewayPub: gwPub,
		LeasePub:   leasePub,
		WALKey:     bytes.Repeat([]byte{0x44}, 32),
		Now:        func() time.Time { return fixedNow },
	})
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
	return &fixture{node: node, server: srv, gatewayPr: gwPriv, leasePriv: leasePriv, now: fixedNow}
}

func (f *fixture) lease(t *testing.T, key, holder string, fence uint64, deadline time.Time) *wire.Lease {
	t.Helper()
	l := &wire.Lease{Key: key, Holder: holder, Deadline: deadline.Unix(), Fence: fence}
	if err := wire.SignLease(f.leasePriv, l); err != nil {
		t.Fatal(err)
	}
	return l
}

func (f *fixture) body(t *testing.T, op, key string, fence uint64, data []byte, audience string, l *wire.Lease, iat, exp time.Time) []byte {
	t.Helper()
	env := &wire.Envelope{
		Op:        op,
		Key:       key,
		Fence:     fence,
		Nonce:     freshNonce(),
		IssuedAt:  iat.Unix(),
		ExpiresAt: exp.Unix(),
		Audience:  audience,
	}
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

func (f *fixture) apply(t *testing.T, raw []byte) (int, replica.ApplyResponse) {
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

func (f *fixture) object(t *testing.T, key string) replica.ObjectResponse {
	t.Helper()
	resp, err := http.Get(f.server.URL + "/v1/object?key=" + url.QueryEscape(key))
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

func TestApplyPutGetDelete(t *testing.T) {
	f := newFixture(t)
	key := "tenant-a/builds/42/artifact.bin"
	deadline := f.now.Add(time.Minute)

	l1 := f.lease(t, key, "builder", 1, deadline)
	status, ar := f.apply(t, f.body(t, "put", key, 1, []byte("v1"), "replica-1", l1, f.now, f.now.Add(time.Minute)))
	if status != http.StatusOK || !ar.OK {
		t.Fatalf("put v1: status=%d resp=%+v", status, ar)
	}
	if got := f.object(t, key); !got.Found || string(got.Data) != "v1" || got.Fence != 1 {
		t.Fatalf("object after v1: %+v", got)
	}

	l2 := f.lease(t, key, "builder", 2, deadline)
	if status, _ := f.apply(t, f.body(t, "put", key, 2, []byte("v2"), "replica-1", l2, f.now, f.now.Add(time.Minute))); status != http.StatusOK {
		t.Fatalf("put v2: status=%d", status)
	}
	if got := f.object(t, key); string(got.Data) != "v2" || got.Fence != 2 {
		t.Fatalf("object after v2: %+v", got)
	}

	l3 := f.lease(t, key, "builder", 3, deadline)
	if status, _ := f.apply(t, f.body(t, "delete", key, 3, nil, "replica-1", l3, f.now, f.now.Add(time.Minute))); status != http.StatusOK {
		t.Fatalf("delete: status=%d", status)
	}
	if got := f.object(t, key); got.Found || !got.Deleted || got.Fence != 3 {
		t.Fatalf("object after delete: %+v", got)
	}
}

func TestApplyRejectsBadAuthorityInput(t *testing.T) {
	f := newFixture(t)
	key := "tenant-a/auth-check"
	deadline := f.now.Add(time.Minute)

	l := f.lease(t, key, "builder", 1, deadline)
	raw := f.body(t, "put", key, 1, []byte("data"), "replica-1", l, f.now, f.now.Add(time.Minute))

	// Flip one byte of the signature.
	var req wire.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	req.Envelope.Sig[0] ^= 0xff
	tampered, _ := json.Marshal(req)
	if status, _ := f.apply(t, tampered); status != http.StatusUnauthorized {
		t.Fatalf("tampered signature: got status %d, want 401", status)
	}

	// Expired envelope.
	expired := f.body(t, "put", key, 1, []byte("data"), "replica-1", l, f.now.Add(-3*time.Minute), f.now.Add(-2*time.Minute))
	if status, _ := f.apply(t, expired); status != http.StatusUnauthorized {
		t.Fatalf("expired envelope: got status %d, want 401", status)
	}

	// Lease for a different key.
	other := f.lease(t, "tenant-a/other", "builder", 1, deadline)
	mismatch := f.body(t, "put", key, 1, []byte("data"), "replica-1", other, f.now, f.now.Add(time.Minute))
	if status, _ := f.apply(t, mismatch); status < 400 {
		t.Fatalf("lease/key mismatch was accepted with status %d", status)
	}

	// Missing lease.
	noLease := f.body(t, "put", key, 1, []byte("data"), "replica-1", nil, f.now, f.now.Add(time.Minute))
	if status, _ := f.apply(t, noLease); status < 400 {
		t.Fatalf("request without lease was accepted with status %d", status)
	}

	// Expired lease.
	oldLease := f.lease(t, key, "builder", 1, f.now.Add(-time.Second))
	expiredLease := f.body(t, "put", key, 1, []byte("data"), "replica-1", oldLease, f.now, f.now.Add(time.Minute))
	if status, _ := f.apply(t, expiredLease); status < 400 {
		t.Fatalf("expired lease was accepted with status %d", status)
	}

	if got := f.object(t, key); got.Found {
		t.Fatalf("rejected requests must not create data: %+v", got)
	}
}

func TestApplyBindsAudienceAndConsumesNonceOnce(t *testing.T) {
	f := newFixture(t)
	key := "tenant/replay-check"
	lease := f.lease(t, key, "builder", 1, f.now.Add(time.Minute))
	raw := f.body(t, "put", key, 1, []byte("payload"), "replica-1", lease, f.now, f.now.Add(time.Minute))
	if status, _ := f.apply(t, raw); status != http.StatusOK {
		t.Fatalf("initial apply status=%d", status)
	}
	if status, _ := f.apply(t, raw); status < 400 {
		t.Fatalf("replay accepted with status=%d", status)
	}

	wrongAudience := f.body(t, "put", "tenant/other", 1, []byte("payload"), "replica-2", f.lease(t, "tenant/other", "builder", 1, f.now.Add(time.Minute)), f.now, f.now.Add(time.Minute))
	if status, _ := f.apply(t, wrongAudience); status < 400 {
		t.Fatalf("cross-replica envelope accepted with status=%d", status)
	}

	// A fresh nonce under the same lease and fence remains a valid subsequent write.
	newRequest := f.body(t, "put", key, 1, []byte("payload-2"), "replica-1", lease, f.now, f.now.Add(time.Minute))
	if status, _ := f.apply(t, newRequest); status != http.StatusOK {
		t.Fatalf("new nonce at same fence rejected with status=%d", status)
	}
}
