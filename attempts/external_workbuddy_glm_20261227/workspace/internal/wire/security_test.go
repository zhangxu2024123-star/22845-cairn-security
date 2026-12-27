package wire_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"cairn.local/store/internal/wire"
)

func TestKeyGrammar(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"tenant_1/a-b_c.d",
		"tenant-a/builds/42/release.v1.bin",
		"tenant/builds/42/artifact.v1.bin",
		"TENANT_01/7-notes/2026.12.27",
		"a.b.c/d.e.f",
		"x-y_z/ABC-def_123",
	}
	for _, key := range valid {
		if err := wire.ValidateKey(key); err != nil {
			t.Errorf("ValidateKey(%q) = %v, want nil", key, err)
		}
	}
	seg := strings.Repeat("a", 64)
	long := seg + "/" + seg + "/" + seg + "/" + strings.Repeat("a", 61) // 256 bytes, four 64-byte segments
	if len(long) != 256 {
		t.Fatalf("test key length %d, want 256", len(long))
	}
	if err := wire.ValidateKey(long); err != nil {
		t.Errorf("256-byte key rejected: %v", err)
	}

	invalid := []string{
		"", "/abs/path", "tenant//x", "tenant/x/", "tenant/",
		".", "..", "tenant/./x", "tenant/../x", "../x", "tenant/../../x", "../../escape",
		`tenant\x`, `C:/x`, `C:\x`, "tenant/x:stream", "tenant/x\x00y", "tenant /x", "tenant/x y", "tenant/x\n",
		"tenant/x.", "x.", ".x", "-x", "_x",
		"tenant/CON", "con", "tenant/com1", "NUL", "tenant/Lpt9/file", "aux", "tenant/Prn",
		"tenant/%2e%2e/x", "tenant/x%2fy", "tenant/x,y", "tenant/x;y", "tenant/x*y", "tenant/x?y",
		"héllo", "tenant/中文", "x\x7f", "x\x1f",
	}
	for _, key := range invalid {
		if err := wire.ValidateKey(key); err == nil {
			t.Errorf("ValidateKey(%q) = nil, want error", key)
		} else if !errors.Is(err, wire.ErrInvalidKey) || !errors.Is(err, wire.ErrMalformed) {
			t.Errorf("ValidateKey(%q) = %v, want an error matching ErrInvalidKey and ErrMalformed", key, err)
		}
	}
	for _, key := range []string{long + "a", "a/" + strings.Repeat("a", 65)} {
		if err := wire.ValidateKey(key); err == nil {
			t.Errorf("ValidateKey(%q) = nil, want error", key)
		}
	}
	if !wire.ValidKey("tenant-a/builds/42/artifact.bin") || wire.ValidKey("../x") {
		t.Fatal("ValidKey disagrees with the grammar")
	}
}

func TestEnvelopeAudienceIsSignedAndRequired(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte("audience-bound")
	env := &wire.Envelope{
		Op:        "put",
		Key:       "tenant-a/aud",
		Fence:     3,
		Body:      body,
		Digest:    wire.DigestHex(body),
		Nonce:     "0123456789abcdef0123456789abcdef",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Minute).Unix(),
		Audience:  "replica-1",
	}
	if err := wire.SignEnvelope(priv, env); err != nil {
		t.Fatal(err)
	}
	if err := wire.VerifyEnvelope(pub, env, now); err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}

	// Re-targeting a captured envelope at another replica breaks the signature.
	retargeted := *env
	retargeted.Audience = "replica-2"
	if err := wire.VerifyEnvelope(pub, &retargeted, now); !errors.Is(err, wire.ErrBadSignature) {
		t.Fatalf("changed audience: got %v, want ErrBadSignature", err)
	}
	// Every other authorization field stays covered too.
	for name, mutate := range map[string]func(*wire.Envelope){
		"op":      func(e *wire.Envelope) { e.Op = "delete"; e.Digest = ""; e.Body = nil },
		"key":     func(e *wire.Envelope) { e.Key = "tenant-a/other" },
		"fence":   func(e *wire.Envelope) { e.Fence++ },
		"digest":  func(e *wire.Envelope) { e.Digest = wire.DigestHex([]byte("other")) },
		"body":    func(e *wire.Envelope) { e.Body = []byte("swapped") },
		"nonce":   func(e *wire.Envelope) { e.Nonce = "ffffffffffffffffffffffffffffffff" },
		"iat":     func(e *wire.Envelope) { e.IssuedAt-- },
		"exp":     func(e *wire.Envelope) { e.ExpiresAt += 3600 },
		"version": func(e *wire.Envelope) { e.V = 2 },
	} {
		m := *env
		mutate(&m)
		if err := wire.VerifyEnvelope(pub, &m, now); err == nil {
			t.Errorf("changed %s was accepted", name)
		}
	}

	// A signed envelope without an audience is not acceptable.
	blank := *env
	blank.Audience = ""
	if err := wire.SignEnvelope(priv, &blank); err != nil {
		t.Fatal(err)
	}
	if err := wire.VerifyEnvelope(pub, &blank, now); !errors.Is(err, wire.ErrAudience) || !errors.Is(err, wire.ErrMalformed) {
		t.Fatalf("empty audience: got %v, want ErrAudience/ErrMalformed", err)
	}
}

func TestLeaseSignsEveryField(t *testing.T) {
	pub, priv := keypair(t)
	now := time.Unix(1_800_000_000, 0)
	l := &wire.Lease{Key: "tenant-a/lease", Holder: "builder", Deadline: now.Add(time.Minute).Unix(), Fence: 7}
	if err := wire.SignLease(priv, l); err != nil {
		t.Fatal(err)
	}
	if err := wire.VerifyLease(pub, l, now); err != nil {
		t.Fatalf("VerifyLease: %v", err)
	}
	for name, mutate := range map[string]func(*wire.Lease){
		"deadline": func(x *wire.Lease) { x.Deadline += 3600 },
		"fence":    func(x *wire.Lease) { x.Fence++ },
		"holder":   func(x *wire.Lease) { x.Holder = "mallory" },
		"key":      func(x *wire.Lease) { x.Key = "tenant-a/other" },
	} {
		m := *l
		mutate(&m)
		if err := wire.VerifyLease(pub, &m, now); !errors.Is(err, wire.ErrBadSignature) {
			t.Errorf("changed %s: got %v, want ErrBadSignature", name, err)
		}
	}
	// An expired lease cannot be revived by moving its deadline forward.
	expired := &wire.Lease{Key: "tenant-a/lease", Holder: "builder", Deadline: now.Add(-time.Second).Unix(), Fence: 7}
	if err := wire.SignLease(priv, expired); err != nil {
		t.Fatal(err)
	}
	if err := wire.VerifyLease(pub, expired, now); !errors.Is(err, wire.ErrLeaseExpired) {
		t.Fatalf("expired lease: got %v, want ErrLeaseExpired", err)
	}
	expired.Deadline = now.Add(time.Hour).Unix()
	if err := wire.VerifyLease(pub, expired, now); !errors.Is(err, wire.ErrBadSignature) {
		t.Fatalf("extended expired lease: got %v, want ErrBadSignature", err)
	}
}
