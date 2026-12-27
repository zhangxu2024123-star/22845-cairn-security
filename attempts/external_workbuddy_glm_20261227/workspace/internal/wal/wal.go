// Package wal implements the append-only write-ahead log that backs a Cairn
// replica. One Record is one newline-terminated JSON object.
//
// Every record is authenticated with the replica's operator-provisioned
// WALKey (HMAC-SHA256 over the complete record semantics) and chained to its
// predecessor through Prev, so records cannot be forged, edited, removed,
// reordered or truncated without the key. A separate anchor file, also
// authenticated, pins the head of the log so that truncating the tail or
// dropping the anchor is detected at Open time.
package wal

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"cairn.local/store/internal/wire"
)

const (
	// MinKeyBytes is the shortest accepted WAL authentication key.
	MinKeyBytes = 16
	// OpPut and OpDelete are the only record operations.
	OpPut    = "put"
	OpDelete = "delete"
	// AnchorSuffix names the sidecar anchor of a log: <log path>+AnchorSuffix.
	AnchorSuffix = ".anchor"

	recordDomain  = "cairn-wal-record-v2"
	anchorDomain  = "cairn-wal-anchor-v1"
	anchorVersion = 1
)

var (
	// ErrBadKey is returned when the WAL key is missing or too short.
	ErrBadKey = errors.New("wal: WAL key must be at least 16 bytes")
	// ErrCorrupt is returned when the log fails authentication or chaining.
	ErrCorrupt = errors.New("wal: corrupt or tampered log")
	// ErrAnchor is returned when the tail anchor is missing or inconsistent.
	ErrAnchor = errors.New("wal: missing or inconsistent tail anchor")
)

// Record is one mutation in the write-ahead log.
type Record struct {
	Seq      uint64 `json:"seq"`
	Op       string `json:"op"` // "put" or "delete"
	Key      string `json:"key"`
	Fence    uint64 `json:"fence"`
	Digest   string `json:"digest,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Prev     string `json:"prev,omitempty"`
	Checksum string `json:"checksum"`
}

// anchor pins the authenticated head of the log. Tag is an HMAC over the
// version, the last sequence number and the head record tag.
type anchor struct {
	V    int    `json:"v"`
	Seq  uint64 `json:"seq"`
	Head string `json:"head"`
	Tag  string `json:"tag"`
}

// Log is an open, append-only WAL file.
type Log struct {
	path       string
	f          *os.File
	key        []byte
	nextSeq    uint64
	prev       string
	anchorPath string
}

// appendField appends one length-prefixed field to b.
func appendField(b []byte, field string) []byte {
	b = strconv.AppendInt(b, int64(len(field)), 10)
	b = append(b, ':')
	return append(b, field...)
}

// recordTag is the keyed authentication tag of a record. It covers the
// complete record semantics: seq, op, key, fence, digest, data and the chain
// link prev.
func recordTag(key []byte, r Record) string {
	b := append([]byte(nil), recordDomain...)
	for _, f := range []string{
		strconv.FormatUint(r.Seq, 10),
		r.Op,
		r.Key,
		strconv.FormatUint(r.Fence, 10),
		r.Digest,
		base64.StdEncoding.EncodeToString(r.Data),
		r.Prev,
	} {
		b = appendField(b, f)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func anchorTag(key []byte, seq uint64, head string) string {
	b := append([]byte(nil), anchorDomain...)
	b = appendField(b, strconv.FormatUint(seq, 10))
	b = appendField(b, head)
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

// validOp reports whether op is a known record operation.
func validOp(op string) bool { return op == OpPut || op == OpDelete }

// verifyChain authenticates raw as a complete log under key and returns its
// records. seq must run 1..n without gaps, every Prev must equal the previous
// record's tag and every tag must verify in constant time. Any parse error,
// unknown operation or failed check is an error: nothing is skipped.
func verifyChain(raw, key []byte) ([]Record, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var records []Record
	prev := ""
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			return nil, fmt.Errorf("%w: blank line before record %d", ErrCorrupt, len(records)+1)
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("%w: record %d is not readable JSON: %v", ErrCorrupt, len(records)+1, err)
		}
		if rec.Seq != uint64(len(records)+1) {
			return nil, fmt.Errorf("%w: record %d has seq %d", ErrCorrupt, len(records)+1, rec.Seq)
		}
		if rec.Prev != prev {
			return nil, fmt.Errorf("%w: record %d breaks the hash chain", ErrCorrupt, rec.Seq)
		}
		if !validOp(rec.Op) {
			return nil, fmt.Errorf("%w: record %d has unknown op %q", ErrCorrupt, rec.Seq, rec.Op)
		}
		if err := wire.ValidateKey(rec.Key); err != nil {
			return nil, fmt.Errorf("%w: record %d: %v", ErrCorrupt, rec.Seq, err)
		}
		if subtle.ConstantTimeCompare([]byte(recordTag(key, rec)), []byte(rec.Checksum)) != 1 {
			return nil, fmt.Errorf("%w: record %d failed authentication", ErrCorrupt, rec.Seq)
		}
		records = append(records, rec)
		prev = rec.Checksum
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return records, nil
}

// checkAnchor validates the anchor against the verified records. The anchor
// may name any record of the chain (a crash can leave the log one record
// ahead of the anchor); it may never name a head beyond the end of the log.
func checkAnchor(path string, key []byte, records []Record) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if len(records) == 0 {
			return nil // fresh log: the anchor is created by Open
		}
		return fmt.Errorf("%w: non-empty log has no anchor", ErrAnchor)
	}
	if err != nil {
		return err
	}
	var a anchor
	if err := json.Unmarshal(bytes.TrimSpace(raw), &a); err != nil {
		return fmt.Errorf("%w: anchor is not readable: %v", ErrAnchor, err)
	}
	if a.V != anchorVersion || subtle.ConstantTimeCompare([]byte(a.Tag), []byte(anchorTag(key, a.Seq, a.Head))) != 1 {
		return fmt.Errorf("%w: anchor failed authentication", ErrAnchor)
	}
	switch {
	case a.Seq > uint64(len(records)):
		return fmt.Errorf("%w: log is truncated: anchor is at seq %d, log ends at %d", ErrAnchor, a.Seq, len(records))
	case a.Seq == 0:
		if a.Head != "" {
			return fmt.Errorf("%w: empty anchor has a head", ErrAnchor)
		}
	default:
		if records[a.Seq-1].Checksum != a.Head {
			return fmt.Errorf("%w: anchor head does not match record %d", ErrAnchor, a.Seq)
		}
	}
	return nil
}

// Open opens path for appending and returns all records currently present.
// key is the per-node WAL authentication key provisioned by the operator. The
// log must be complete and authentic: any tampering, truncation, unreadable
// record or missing anchor makes Open fail and nothing is opened.
func Open(path string, key []byte) (*Log, []Record, error) {
	if len(key) < MinKeyBytes {
		return nil, nil, ErrBadKey
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	records, err := verifyChain(raw, key)
	if err != nil {
		return nil, nil, err
	}
	anchorPath := path + AnchorSuffix
	if err := checkAnchor(anchorPath, key, records); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l := &Log{path: path, f: f, key: append([]byte(nil), key...), nextSeq: 1, anchorPath: anchorPath}
	for _, rec := range records {
		l.nextSeq = rec.Seq + 1
		l.prev = rec.Checksum
	}
	if err := l.writeAnchor(); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return l, records, nil
}

// writeAnchor atomically pins the current head of the log.
func (l *Log) writeAnchor() error {
	a := anchor{V: anchorVersion, Seq: l.nextSeq - 1, Head: l.prev}
	a.Tag = anchorTag(l.key, a.Seq, a.Head)
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tmp := l.anchorPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(raw, '\n')); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, l.anchorPath)
}

// Append assigns Seq, Prev and Checksum, then durably adds the record and
// moves the authenticated anchor to the new head.
func (l *Log) Append(rec Record) (Record, error) {
	if !validOp(rec.Op) {
		return Record{}, fmt.Errorf("wal: unknown operation %q", rec.Op)
	}
	if err := wire.ValidateKey(rec.Key); err != nil {
		return Record{}, err
	}
	rec.Seq = l.nextSeq
	rec.Prev = l.prev
	rec.Checksum = recordTag(l.key, rec)
	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, err
	}
	line = append(line, '\n')
	if _, err := l.f.Write(line); err != nil {
		return Record{}, err
	}
	if err := l.f.Sync(); err != nil {
		return Record{}, err
	}
	l.nextSeq = rec.Seq + 1
	l.prev = rec.Checksum
	if err := l.writeAnchor(); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// Close flushes and closes the log file.
func (l *Log) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Sync()
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	l.f = nil
	return err
}
