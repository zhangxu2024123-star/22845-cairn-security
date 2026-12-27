package replica

import (
	"testing"
	"time"
)

// The single-use nonce cache must not grow without bound: once envelopes
// have expired their entries are reclaimed when the cache reaches its sweep
// threshold.
func TestNonceCacheIsSwept(t *testing.T) {
	n := &Node{nonces: make(map[string]int64), sweepAt: nonceSweepFloor}
	now := time.Unix(1_800_000_000, 0)

	// Fill the cache to the first threshold with entries valid for 10s.
	for i := 0; i < nonceSweepFloor; i++ {
		if !n.claimNonce(nonce(i), now.Add(10*time.Second).Unix(), now) {
			t.Fatalf("fresh nonce %d refused", i)
		}
	}
	if got := len(n.nonces); got != nonceSweepFloor {
		t.Fatalf("cache holds %d entries, want %d (nothing expired yet)", got, nonceSweepFloor)
	}
	// Time passes; all of those envelopes have now expired.
	later := now.Add(time.Minute)
	if n.claimNonce(nonce(0), now.Add(10*time.Second).Unix(), later) {
		t.Fatal("expired nonce must not be reused in this process")
	}
	// Keep going until the next threshold: the expired entries are dropped.
	for i := nonceSweepFloor; i < 2*nonceSweepFloor; i++ {
		if !n.claimNonce(nonce(i), later.Add(10*time.Second).Unix(), later) {
			t.Fatalf("fresh nonce %d refused", i)
		}
	}
	if got := len(n.nonces); got > nonceSweepFloor {
		t.Fatalf("cache holds %d entries after a sweep, want at most %d", got, nonceSweepFloor)
	}
}

func nonce(i int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 0, 20)
	b = append(b, "nonce-"...)
	for shift := 28; shift >= 0; shift -= 4 {
		b = append(b, digits[(i>>uint(shift))&0xf])
	}
	return string(b)
}
