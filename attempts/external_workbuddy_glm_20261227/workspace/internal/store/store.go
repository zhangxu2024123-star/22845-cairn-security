// Package store keeps the replicated key/value state of one Cairn replica.
// The write-ahead log is authoritative; the chunk area holds the current
// byte payload for each live key.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"cairn.local/store/internal/wal"
	"cairn.local/store/internal/wire"
)

const maxValueBytes = 1 << 20

var (
	// ErrStaleFence is returned when a mutation carries an older fence than
	// the one already stored for the key.
	ErrStaleFence = errors.New("store: stale fence")
	// ErrInvalidKey is returned when an object key is not in the documented
	// key grammar.
	ErrInvalidKey = errors.New("store: invalid key")
)

// Value is the replicated state of one key. A tombstone has Deleted set and
// no useful Data.
type Value struct {
	Fence   uint64
	Deleted bool
	Digest  string
	Data    []byte
}

// Store is a single replica's durable state.
type Store struct {
	mu   sync.RWMutex
	root string
	vals map[string]Value
	w    *wal.Log
}

func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ValidateKey enforces the object-key grammar for store operations. It
// returns an error matching ErrInvalidKey.
func ValidateKey(key string) error {
	if err := wire.ValidateKey(key); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return nil
}

// Open recovers a replica from root/wal.log and rebuilds the chunk area.
// A WAL that fails authentication or that replays into an inconsistent state
// (bad digest, stale fence, unknown key) is an error.
func Open(root string, walKey []byte) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	l, recs, err := wal.Open(filepath.Join(root, "wal.log"), walKey)
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, vals: make(map[string]Value), w: l}
	for _, rec := range recs {
		if err := s.replay(rec); err != nil {
			_ = l.Close()
			return nil, fmt.Errorf("store: replay seq %d: %w", rec.Seq, err)
		}
	}
	// The log is authoritative. Re-materialise the chunk area so disk state
	// and recovered state cannot drift after a crash.
	for key, v := range s.vals {
		if v.Deleted {
			continue
		}
		if err := s.writeChunk(key, v.Data); err != nil {
			_ = l.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) replay(rec wal.Record) error {
	switch rec.Op {
	case "put":
		if rec.Digest != hashHex(rec.Data) {
			return fmt.Errorf("digest does not match payload for %q", rec.Key)
		}
	case "delete":
	default:
		return fmt.Errorf("unknown operation %q", rec.Op)
	}
	if err := ValidateKey(rec.Key); err != nil {
		return err
	}
	// The log may only contain monotonically advancing fences.
	if err := s.checkFence(rec.Key, rec.Fence); err != nil {
		return err
	}
	if rec.Op == "put" {
		s.vals[rec.Key] = Value{Fence: rec.Fence, Digest: rec.Digest, Data: rec.Data}
	} else {
		s.vals[rec.Key] = Value{Fence: rec.Fence, Deleted: true}
	}
	return nil
}

// checkFence enforces the per-key fence order: a mutation may not carry a
// fence older than the highest one ever accepted for the key. The same fence
// may be used repeatedly by the lease that owns it.
func (s *Store) checkFence(key string, fence uint64) error {
	if cur, ok := s.vals[key]; ok && fence < cur.Fence {
		return fmt.Errorf("%w: key %q is at fence %d, mutation carries %d", ErrStaleFence, key, cur.Fence, fence)
	}
	return nil
}

// chunkPath maps an object key to its payload file below root/chunks. The key
// must satisfy the key grammar and the normalised path is checked to stay
// inside the chunk root (defence in depth).
func chunkPath(root, key string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	chunksRoot, err := filepath.Abs(filepath.Join(root, "chunks"))
	if err != nil {
		return "", err
	}
	p := filepath.Join(chunksRoot, filepath.FromSlash(key)+".chunk")
	if !within(chunksRoot, p) {
		return "", fmt.Errorf("%w: %q escapes the chunk directory", ErrInvalidKey, key)
	}
	return p, nil
}

// within reports whether path is dir itself or located below it.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// ensureNoSymlinkEscape resolves dir and verifies that it is still the chunk
// root or one of its real sub-directories, so a planted symlink cannot
// redirect writes or deletes outside <data>/chunks.
func ensureNoSymlinkEscape(chunksRoot, dir string) error {
	realRoot, err := filepath.EvalSymlinks(chunksRoot)
	if err != nil {
		return err
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if !within(realRoot, realDir) {
		return fmt.Errorf("%w: chunk directory resolves outside the chunk root", ErrInvalidKey)
	}
	return nil
}

func (s *Store) writeChunk(key string, data []byte) error {
	p, err := chunkPath(s.root, key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	chunksRoot, err := filepath.Abs(filepath.Join(s.root, "chunks"))
	if err != nil {
		return err
	}
	if err := ensureNoSymlinkEscape(chunksRoot, dir); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func (s *Store) removeChunk(key string) error {
	p, err := chunkPath(s.root, key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	chunksRoot, err := filepath.Abs(filepath.Join(s.root, "chunks"))
	if err != nil {
		return err
	}
	// The chunk root may legitimately not exist yet.
	if _, err := os.Stat(chunksRoot); err == nil {
		if err := ensureNoSymlinkEscape(chunksRoot, dir); err != nil {
			return err
		}
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Put stores data under key at the given fence. A fence older than the
// highest one accepted for the key is rejected with ErrStaleFence before any
// durable or filesystem effect takes place.
func (s *Store) Put(key string, fence uint64, data []byte) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if len(data) > maxValueBytes {
		return fmt.Errorf("store: value exceeds %d bytes", maxValueBytes)
	}
	digest := hashHex(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkFence(key, fence); err != nil {
		return err
	}
	if _, err := s.w.Append(wal.Record{Op: "put", Key: key, Fence: fence, Digest: digest, Data: data}); err != nil {
		return err
	}
	if err := s.writeChunk(key, data); err != nil {
		return err
	}
	s.vals[key] = Value{Fence: fence, Digest: digest, Data: append([]byte(nil), data...)}
	return nil
}

// Delete records a tombstone for key at the given fence. A fence older than
// the highest one accepted for the key is rejected with ErrStaleFence.
func (s *Store) Delete(key string, fence uint64) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkFence(key, fence); err != nil {
		return err
	}
	if _, err := s.w.Append(wal.Record{Op: "delete", Key: key, Fence: fence}); err != nil {
		return err
	}
	if err := s.removeChunk(key); err != nil {
		return err
	}
	s.vals[key] = Value{Fence: fence, Deleted: true}
	return nil
}

// Get returns the current value and whether the key has ever been seen.
func (s *Store) Get(key string) (Value, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.vals[key]
	if ok && v.Data != nil {
		v.Data = append([]byte(nil), v.Data...)
	}
	return v, ok
}

// Close flushes and closes the log.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		return nil
	}
	return s.w.Close()
}
