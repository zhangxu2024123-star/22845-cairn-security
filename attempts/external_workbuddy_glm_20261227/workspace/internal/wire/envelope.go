// Package wire defines the signed messages exchanged between the Cairn
// gateway and its storage replicas, and the write-lease token carried with
// mutating requests.
package wire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	ProtocolVersion = 1
	MaxBodyBytes    = 1 << 20
	MaxClockSkew    = 2 * time.Minute
	MaxEnvelopeTTL  = 15 * time.Minute
	MaxKeyBytes     = 256
	MaxSegmentBytes = 64
	MaxAudience     = 128
)

var (
	ErrMalformed    = errors.New("wire: malformed message")
	ErrBadSignature = errors.New("wire: bad signature")
	ErrExpired      = errors.New("wire: expired")
	ErrNotYetValid  = errors.New("wire: not yet valid")
	ErrUnsupported  = errors.New("wire: unsupported operation")
	// ErrAudience is returned for an envelope whose audience is missing or
	// names another replica.
	ErrAudience = errors.New("wire: envelope audience missing or mismatched")
	// ErrInvalidKey is returned for an object key outside the documented key
	// grammar. It also matches ErrMalformed.
	ErrInvalidKey = errors.New("wire: invalid object key")
)

// windowsReserved lists segment base names (the part before the first '.') that
// Windows maps onto device files regardless of extension.
var windowsReserved = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}
	for i := 1; i <= 9; i++ {
		m["COM"+strconv.Itoa(i)] = true
		m["LPT"+strconv.Itoa(i)] = true
	}
	return m
}()

// Envelope is one gateway-authenticated mutation addressed to a replica.
// The logical object version is Fence: the gateway hands out an increasing
// fence for every lease grant on a key.
type Envelope struct {
	V         int    `json:"v"`
	Op        string `json:"op"` // "put" or "delete"
	Key       string `json:"key"`
	Fence     uint64 `json:"fence"`
	Digest    string `json:"digest,omitempty"` // hex SHA-256 of Body (put only)
	Body      []byte `json:"body,omitempty"`
	Nonce     string `json:"nonce"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Audience  string `json:"aud,omitempty"`
	Sig       []byte `json:"sig"`
}

// Lease is a capability issued by the lease authority. A replica accepts a
// mutation only when it carries a lease for the same key and fence.
type Lease struct {
	Key      string `json:"key"`
	Holder   string `json:"holder"`
	Deadline int64  `json:"deadline"`
	Fence    uint64 `json:"fence"`
	Sig      []byte `json:"sig"`
}

// Request is the JSON body of POST /v1/apply.
type Request struct {
	Envelope *Envelope `json:"envelope"`
	Lease    *Lease    `json:"lease,omitempty"`
}

// DigestHex returns the lowercase hex SHA-256 digest of b.
func DigestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// appendField appends one length-prefixed field so that no delimiter inside a
// field value can shift the meaning of the following fields.
func appendField(b []byte, field string) []byte {
	b = strconv.AppendInt(b, int64(len(field)), 10)
	b = append(b, ':')
	return append(b, field...)
}

// SigningBytes returns the bytes covered by the gateway signature. Every
// authorization-relevant field is covered: version, operation, object key,
// fence, body digest (and the body itself via its digest), nonce, validity
// window and the replica audience.
func SigningBytes(env *Envelope) []byte {
	if env == nil {
		return nil
	}
	b := append([]byte(nil), "cairn-envelope-v2"...)
	for _, f := range []string{
		strconv.Itoa(env.V),
		env.Op,
		env.Key,
		strconv.FormatUint(env.Fence, 10),
		env.Digest,
		DigestHex(env.Body),
		env.Nonce,
		strconv.FormatInt(env.IssuedAt, 10),
		strconv.FormatInt(env.ExpiresAt, 10),
		env.Audience,
	} {
		b = appendField(b, f)
	}
	return b
}

// SignEnvelope fills V and Sig.
func SignEnvelope(priv ed25519.PrivateKey, env *Envelope) error {
	if env == nil || len(priv) != ed25519.PrivateKeySize {
		return ErrMalformed
	}
	env.V = ProtocolVersion
	env.Sig = ed25519.Sign(priv, SigningBytes(env))
	return nil
}

// VerifyEnvelope checks the gateway signature, bound values and freshness.
// The audience must be present; the replica compares it with its own ID.
func VerifyEnvelope(pub ed25519.PublicKey, env *Envelope, now time.Time) error {
	if env == nil || len(pub) != ed25519.PublicKeySize {
		return ErrMalformed
	}
	if env.V != ProtocolVersion {
		return ErrMalformed
	}
	if len(env.Sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, SigningBytes(env), env.Sig) {
		return ErrBadSignature
	}
	switch env.Op {
	case "put", "delete":
	default:
		return ErrUnsupported
	}
	if env.Key == "" || len(env.Key) > MaxKeyBytes {
		return ErrMalformed
	}
	if env.Audience == "" {
		return fmt.Errorf("%w: %w", ErrMalformed, ErrAudience)
	}
	if len(env.Audience) > MaxAudience {
		return ErrMalformed
	}
	if len(env.Nonce) < 16 || len(env.Nonce) > 128 {
		return ErrMalformed
	}
	if env.IssuedAt <= 0 || env.ExpiresAt <= env.IssuedAt {
		return ErrMalformed
	}
	if env.ExpiresAt-env.IssuedAt > int64(MaxEnvelopeTTL/time.Second) {
		return ErrMalformed
	}
	if now.Add(MaxClockSkew).Before(time.Unix(env.IssuedAt, 0)) {
		return ErrNotYetValid
	}
	if !now.Before(time.Unix(env.ExpiresAt, 0)) {
		return ErrExpired
	}
	if len(env.Body) > MaxBodyBytes {
		return ErrMalformed
	}
	switch env.Op {
	case "put":
		if env.Digest != DigestHex(env.Body) {
			return ErrMalformed
		}
	case "delete":
		if len(env.Body) != 0 || env.Digest != "" {
			return ErrMalformed
		}
	}
	return nil
}

// ValidKey reports whether key conforms to the object-key grammar of
// docs/KEY_GRAMMAR.md.
func ValidKey(key string) bool { return ValidateKey(key) == nil }

// ValidateKey enforces the portable object-key grammar that both the gateway
// and every replica apply before an object key reaches the filesystem:
//
//   - 1..256 ASCII bytes, "/"-separated segments of 1..64 bytes;
//   - each segment starts with an ASCII letter or digit and otherwise only
//     contains letters, digits, '.', '_' and '-';
//   - no empty segment, no trailing '.', no Windows device name;
//   - no separators other than '/', no control or whitespace bytes.
//
// The returned error matches both ErrInvalidKey and ErrMalformed.
func ValidateKey(key string) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %w: "+format, append([]any{ErrInvalidKey, ErrMalformed}, args...)...)
	}
	if len(key) == 0 || len(key) > MaxKeyBytes {
		return bad("key length %d is outside 1..%d", len(key), MaxKeyBytes)
	}
	for rest := key; ; {
		i := strings.IndexByte(rest, '/')
		seg := rest
		if i >= 0 {
			seg, rest = rest[:i], rest[i+1:]
		} else {
			rest = ""
		}
		if n := len(seg); n < 1 || n > MaxSegmentBytes {
			return bad("segment %q is empty or longer than %d bytes", seg, MaxSegmentBytes)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if alnum {
				continue
			}
			if i == 0 || !(c == '.' || c == '_' || c == '-') {
				return bad("segment %q contains byte 0x%02x at position %d", seg, c, i)
			}
		}
		if strings.HasSuffix(seg, ".") {
			return bad("segment %q ends with '.'", seg)
		}
		base, _, _ := strings.Cut(seg, ".")
		if windowsReserved[strings.ToUpper(base)] {
			return bad("segment %q is a Windows device name", seg)
		}
		if i < 0 {
			return nil
		}
	}
}
