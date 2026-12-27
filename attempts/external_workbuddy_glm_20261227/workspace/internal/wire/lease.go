package wire

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"time"
)

var (
	ErrLeaseExpired  = errors.New("wire: lease expired")
	ErrLeaseMismatch = errors.New("wire: lease does not match request")
)

// LeaseSigningBytes returns the bytes covered by the lease-authority
// signature. Every field of the token is signed, so the holder cannot extend
// the deadline or raise the fence of a lease it was given.
func LeaseSigningBytes(l *Lease) []byte {
	if l == nil {
		return nil
	}
	b := append([]byte(nil), "cairn-lease-v2"...)
	for _, f := range []string{l.Key, l.Holder, strconv.FormatInt(l.Deadline, 10), strconv.FormatUint(l.Fence, 10)} {
		b = appendField(b, f)
	}
	return b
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
	if now.Unix() >= l.Deadline {
		return ErrLeaseExpired
	}
	return nil
}
