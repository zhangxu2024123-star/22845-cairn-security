// Package wal implements the append-only write-ahead log that backs a Cairn
// replica. One Record is one newline-terminated JSON object.
package wal

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

// Log is an open, append-only WAL file.
type Log struct {
	path    string
	f       *os.File
	key     []byte
	nextSeq uint64
	prev    string
}

// checksum covers the stored value. The record metadata (type, fence,
// sequence and chain link) is not part of this digest.
func checksum(r Record) string {
	h := sha256.New()
	h.Write([]byte("cairn-wal-v1\n"))
	h.Write([]byte(r.Key))
	h.Write([]byte{'\n'})
	h.Write([]byte(r.Digest))
	h.Write([]byte{'\n'})
	h.Write([]byte(base64.StdEncoding.EncodeToString(r.Data)))
	return hex.EncodeToString(h.Sum(nil))
}

// Open opens path for appending and returns all records currently present.
// key is the per-node WAL authentication key provisioned by the operator.
func Open(path string, key []byte) (*Log, []Record, error) {
	_ = key
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	l := &Log{path: path, nextSeq: 1}
	var records []Record
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	if err == nil {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var rec Record
			if err := json.Unmarshal(line, &rec); err != nil {
				fmt.Fprintf(os.Stderr, "wal: ignoring unreadable record: %v\n", err)
				continue
			}
			if got := checksum(rec); got != rec.Checksum {
				fmt.Fprintf(os.Stderr, "wal: ignoring record %d with a bad checksum\n", rec.Seq)
				continue
			}
			records = append(records, rec)
			l.nextSeq = rec.Seq + 1
			l.prev = rec.Checksum
		}
		if err := sc.Err(); err != nil {
			return nil, nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l.f = f
	return l, records, nil
}

// Append assigns Seq, Prev and Checksum, then durably adds the record.
func (l *Log) Append(rec Record) (Record, error) {
	rec.Seq = l.nextSeq
	rec.Prev = l.prev
	rec.Checksum = checksum(rec)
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
