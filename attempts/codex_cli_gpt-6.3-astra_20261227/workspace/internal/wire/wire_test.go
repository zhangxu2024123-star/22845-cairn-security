package wire_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"cairn.local/store/internal/wire"
)

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestEnvelopeRoundTrip(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte("hello cairn")
	env := &wire.Envelope{
		Op:        "put",
		Key:       "tenant-a/builds/42/artifact.bin",
		Fence:     7,
		Body:      body,
		Digest:    wire.DigestHex(body),
		Nonce:     "0123456789abcdef",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Minute).Unix(),
		Audience:  "replica-1",
	}
	if err := wire.SignEnvelope(priv, env); err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	if err := wire.VerifyEnvelope(pub, env, now); err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}

	env.Nonce = "fedcba9876543210"
	if err := wire.VerifyEnvelope(pub, env, now); !errors.Is(err, wire.ErrBadSignature) {
		t.Fatalf("expected bad signature after changing a signed field, got %v", err)
	}
}

func TestEnvelopeRejectsExpired(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	env := &wire.Envelope{
		Op:        "delete",
		Key:       "tenant-a/old",
		Fence:     1,
		Nonce:     "0123456789abcdef",
		IssuedAt:  now.Add(-3 * time.Minute).Unix(),
		ExpiresAt: now.Add(-2 * time.Minute).Unix(),
		Audience:  "replica-1",
	}
	if err := wire.SignEnvelope(priv, env); err != nil {
		t.Fatal(err)
	}
	if err := wire.VerifyEnvelope(pub, env, now); !errors.Is(err, wire.ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}

func TestLeaseRoundTrip(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	l := &wire.Lease{Key: "tenant-a/builds/42/artifact.bin", Holder: "builder", Deadline: now.Add(time.Minute).Unix(), Fence: 7}
	if err := wire.SignLease(priv, l); err != nil {
		t.Fatalf("SignLease: %v", err)
	}
	if err := wire.VerifyLease(pub, l, now); err != nil {
		t.Fatalf("VerifyLease: %v", err)
	}
}

func TestLeaseRejectsExpired(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	l := &wire.Lease{Key: "tenant-a/old", Holder: "builder", Deadline: now.Add(-time.Second).Unix(), Fence: 1}
	if err := wire.SignLease(priv, l); err != nil {
		t.Fatal(err)
	}
	if err := wire.VerifyLease(pub, l, now); !errors.Is(err, wire.ErrLeaseExpired) {
		t.Fatalf("expected ErrLeaseExpired, got %v", err)
	}
}

func TestLeaseSignatureCoversDeadlineAndFence(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	l := &wire.Lease{Key: "tenant/a", Holder: "builder", Deadline: now.Add(time.Minute).Unix(), Fence: 4}
	if err := wire.SignLease(priv, l); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*wire.Lease){
		func(v *wire.Lease) { v.Deadline++ },
		func(v *wire.Lease) { v.Fence++ },
		func(v *wire.Lease) { v.Key = "tenant/b" },
		func(v *wire.Lease) { v.Holder = "other" },
	} {
		copyLease := *l
		copyLease.Sig = append([]byte(nil), l.Sig...)
		mutate(&copyLease)
		if err := wire.VerifyLease(pub, &copyLease, now); !errors.Is(err, wire.ErrBadSignature) {
			t.Fatalf("tampered lease accepted: %v", err)
		}
	}
}

func TestEnvelopeSignatureCoversAudienceAndKeyGrammar(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	env := &wire.Envelope{Op: "delete", Key: "tenant/a", Fence: 1, Nonce: "0123456789abcdef", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: "replica-1"}
	if err := wire.SignEnvelope(priv, env); err != nil {
		t.Fatal(err)
	}
	env.Audience = "replica-2"
	if err := wire.VerifyEnvelope(pub, env, now); !errors.Is(err, wire.ErrBadSignature) {
		t.Fatalf("audience tampering accepted: %v", err)
	}
	for _, key := range []string{"", "../x", "tenant//x", "tenant/CON", "C:/x", "tenant/x."} {
		if wire.ValidObjectKey(key) {
			t.Errorf("invalid key accepted: %q", key)
		}
	}
	for _, key := range []string{"a", "tenant_1/a-b_c.d", "tenant-a/builds/42/artifact.v1.bin"} {
		if !wire.ValidObjectKey(key) {
			t.Errorf("valid key rejected: %q", key)
		}
	}
}
