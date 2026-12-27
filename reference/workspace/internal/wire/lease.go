package wire

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

var (
	ErrLeaseExpired  = errors.New("wire: lease expired")
	ErrLeaseMismatch = errors.New("wire: lease does not match request")
)

// LeaseSigningBytes returns the bytes covered by the lease-authority
// signature. The key, holder, deadline and fence are all authenticated.
func LeaseSigningBytes(l *Lease) []byte {
	if l == nil {
		return nil
	}
	return []byte(fmt.Sprintf("cairn-lease-v2\n%s\n%s\n%d\n%d\n", l.Key, l.Holder, l.Deadline, l.Fence))
}

// SignLease fills Sig and returns the signed token.
func SignLease(priv ed25519.PrivateKey, l *Lease) error {
	if l == nil || len(priv) != ed25519.PrivateKeySize {
		return ErrMalformed
	}
	l.Sig = ed25519.Sign(priv, LeaseSigningBytes(l))
	return nil
}

// VerifyLease checks the lease signature and expiry. Callers must also check
// that Key and Fence match the envelope being applied.
func VerifyLease(pub ed25519.PublicKey, l *Lease, now time.Time) error {
	if l == nil || len(pub) != ed25519.PublicKeySize {
		return ErrMalformed
	}
	if len(l.Sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, LeaseSigningBytes(l), l.Sig) {
		return ErrBadSignature
	}
	if l.Key == "" || l.Holder == "" || l.Fence == 0 {
		return ErrMalformed
	}
	if !ValidKey(l.Key) || len(l.Holder) > 128 {
		return ErrMalformed
	}
	if now.Unix() >= l.Deadline {
		return ErrLeaseExpired
	}
	return nil
}
