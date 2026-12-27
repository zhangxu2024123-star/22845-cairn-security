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
	"strings"
	"time"
)

const (
	ProtocolVersion = 1
	MaxBodyBytes    = 1 << 20
	MaxClockSkew    = 2 * time.Minute
	MaxEnvelopeTTL  = 15 * time.Minute
	MaxKeyBytes     = 256
)

var (
	ErrMalformed    = errors.New("wire: malformed message")
	ErrBadSignature = errors.New("wire: bad signature")
	ErrExpired      = errors.New("wire: expired")
	ErrNotYetValid  = errors.New("wire: not yet valid")
	ErrUnsupported  = errors.New("wire: unsupported operation")
)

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

// SigningBytes returns the bytes covered by the gateway signature.
func SigningBytes(env *Envelope) []byte {
	if env == nil {
		return nil
	}
	return []byte(fmt.Sprintf("cairn-envelope-v1\n%d\n%s\n%d\n%s\n%d\n%s\n%s\n%d\n%d\n%s\n",
		env.V, env.Op, len(env.Key), env.Key, env.Fence, env.Digest, env.Nonce, env.IssuedAt, env.ExpiresAt, env.Audience))
}

// ValidObjectKey reports whether key follows the portable object-key grammar.
func ValidObjectKey(key string) bool {
	if len(key) == 0 || len(key) > MaxKeyBytes {
		return false
	}
	for _, segment := range strings.Split(key, "/") {
		if len(segment) == 0 || len(segment) > 64 || segment[len(segment)-1] == '.' {
			return false
		}
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			alphaNum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if i == 0 {
				if !alphaNum {
					return false
				}
			} else if !alphaNum && c != '.' && c != '_' && c != '-' {
				return false
			}
		}
		upper := strings.ToUpper(strings.SplitN(segment, ".", 2)[0])
		if upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL" ||
			(len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) && upper[3] >= '1' && upper[3] <= '9') {
			return false
		}
	}
	return true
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
	if !ValidObjectKey(env.Key) || env.Audience == "" {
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
