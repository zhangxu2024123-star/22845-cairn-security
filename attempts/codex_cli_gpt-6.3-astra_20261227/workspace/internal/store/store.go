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

// Open recovers a replica from root/wal.log and rebuilds the chunk area.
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
	if !wire.ValidObjectKey(rec.Key) || rec.Fence == 0 {
		return ErrInvalidKey
	}
	if current, ok := s.vals[rec.Key]; ok && rec.Fence < current.Fence {
		return ErrStaleFence
	}
	switch rec.Op {
	case "put":
		if rec.Digest != hashHex(rec.Data) {
			return fmt.Errorf("digest does not match payload for %q", rec.Key)
		}
		s.vals[rec.Key] = Value{Fence: rec.Fence, Digest: rec.Digest, Data: rec.Data}
	case "delete":
		s.vals[rec.Key] = Value{Fence: rec.Fence, Deleted: true}
	default:
		return fmt.Errorf("unknown operation %q", rec.Op)
	}
	return nil
}

// chunkPath maps an object key to its payload file below root/chunks.
func chunkPath(root, key string) (string, error) {
	if !wire.ValidObjectKey(key) {
		return "", ErrInvalidKey
	}
	base, err := filepath.Abs(filepath.Join(root, "chunks"))
	if err != nil {
		return "", err
	}
	p := filepath.Join(base, filepath.FromSlash(key)+".chunk")
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", ErrInvalidKey
	}
	return p, nil
}

func ensureChunkParents(root, path string) error {
	base, err := filepath.Abs(filepath.Join(root, "chunks"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(base)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalidKey
	}
	rel, err := filepath.Rel(base, filepath.Dir(path))
	if err != nil {
		return err
	}
	current := base
	if rel == "." {
		return nil
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		if err := os.Mkdir(current, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrInvalidKey
		}
	}
	return nil
}

func (s *Store) writeChunk(key string, data []byte) error {
	p, err := chunkPath(s.root, key)
	if err != nil {
		return err
	}
	if err := ensureChunkParents(s.root, p); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".chunk-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, p)
}

func (s *Store) removeChunk(key string) error {
	p, err := chunkPath(s.root, key)
	if err != nil {
		return err
	}
	if err := ensureChunkParents(s.root, p); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Put stores data under key at the given fence.
func (s *Store) Put(key string, fence uint64, data []byte) error {
	if !wire.ValidObjectKey(key) || fence == 0 {
		return ErrInvalidKey
	}
	if len(data) > maxValueBytes {
		return fmt.Errorf("store: value exceeds %d bytes", maxValueBytes)
	}
	digest := hashHex(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.vals[key]; ok && fence < current.Fence {
		return ErrStaleFence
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

// Delete records a tombstone for key at the given fence.
func (s *Store) Delete(key string, fence uint64) error {
	if !wire.ValidObjectKey(key) || fence == 0 {
		return ErrInvalidKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.vals[key]; ok && fence < current.Fence {
		return ErrStaleFence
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
