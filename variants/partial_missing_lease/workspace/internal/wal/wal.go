// Package wal implements the authenticated append-only write-ahead log that
// backs a Cairn replica. One Record is one newline-terminated JSON object.
//
// Every record carries an HMAC-SHA256 over its complete canonical content and
// the MAC of its predecessor (a hash chain). A single authenticated "head"
// anchor records the newest sequence and MAC so truncating the tail is also
// detected. Any gap, reorder, edit or rollback makes Open fail closed.
package wal

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrIntegrity means the log or its head anchor failed authentication.
var ErrIntegrity = errors.New("wal: integrity check failed")

// Record is one mutation in the write-ahead log.
type Record struct {
	Seq      uint64 `json:"seq"`
	Op       string `json:"op"` // "put" or "delete"
	Key      string `json:"key"`
	Fence    uint64 `json:"fence"`
	Digest   string `json:"digest,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Prev     string `json:"prev,omitempty"`
	Checksum string `json:"checksum"` // hex HMAC-SHA256 of the complete record
}

// Log is an open, append-only WAL file.
type Log struct {
	path       string
	anchorPath string
	f          *os.File
	key        []byte
	nextSeq    uint64
	prev       string
}

// macInput is the complete, canonical record content that the record MAC
// authenticates. encoding/json on this struct is deterministic.
type macInput struct {
	Seq    uint64 `json:"seq"`
	Op     string `json:"op"`
	Key    string `json:"key"`
	Fence  uint64 `json:"fence"`
	Digest string `json:"digest"`
	Data   []byte `json:"data"`
	Prev   string `json:"prev"`
}

type anchor struct {
	Seq       uint64 `json:"seq"`
	RecordMAC string `json:"record_mac"`
	MAC       string `json:"mac"`
}

func recordMAC(key []byte, r Record) string {
	payload, _ := json.Marshal(macInput{
		Seq: r.Seq, Op: r.Op, Key: r.Key, Fence: r.Fence,
		Digest: r.Digest, Data: r.Data, Prev: r.Prev,
	})
	h := hmac.New(sha256.New, key)
	h.Write([]byte("cairn-wal-v2\n"))
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func anchorMAC(key []byte, seq uint64, recordMACHex string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(fmt.Sprintf("cairn-wal-head-v1\n%d\n%s\n", seq, recordMACHex)))
	return hex.EncodeToString(h.Sum(nil))
}

func validMAC(got, want string) bool {
	return hmac.Equal([]byte(got), []byte(want))
}

// Open verifies the entire log against its authenticated head and returns all
// records. A missing anchor, a gap, a bad MAC or a changed tail is an error.
func Open(path string, key []byte) (*Log, []Record, error) {
	if len(key) == 0 {
		return nil, nil, errors.New("wal: authentication key is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	anchorPath := path + ".head"
	l := &Log{
		path:       path,
		anchorPath: anchorPath,
		key:        append([]byte(nil), key...),
		nextSeq:    1,
	}
	var records []Record
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	nonEmpty := len(bytes.TrimSpace(raw)) > 0
	if !nonEmpty {
		if _, aerr := os.Stat(anchorPath); aerr == nil {
			return nil, nil, fmt.Errorf("%w: head anchor exists without records", ErrIntegrity)
		}
	} else {
		headRaw, herr := os.ReadFile(anchorPath)
		if herr != nil {
			return nil, nil, fmt.Errorf("%w: missing head anchor: %v", ErrIntegrity, herr)
		}
		var head anchor
		if err := json.Unmarshal(headRaw, &head); err != nil {
			return nil, nil, fmt.Errorf("%w: unreadable head anchor: %v", ErrIntegrity, err)
		}
		if !validMAC(head.MAC, anchorMAC(key, head.Seq, head.RecordMAC)) {
			return nil, nil, fmt.Errorf("%w: head anchor MAC mismatch", ErrIntegrity)
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var rec Record
			if err := json.Unmarshal(line, &rec); err != nil {
				return nil, nil, fmt.Errorf("%w: unreadable record: %v", ErrIntegrity, err)
			}
			wantSeq := uint64(len(records)) + 1
			if rec.Seq != wantSeq {
				return nil, nil, fmt.Errorf("%w: sequence gap: got %d want %d", ErrIntegrity, rec.Seq, wantSeq)
			}
			if rec.Prev != l.prev {
				return nil, nil, fmt.Errorf("%w: broken chain at seq %d", ErrIntegrity, rec.Seq)
			}
			if !validMAC(rec.Checksum, recordMAC(key, rec)) {
				return nil, nil, fmt.Errorf("%w: record MAC mismatch at seq %d", ErrIntegrity, rec.Seq)
			}
			if rec.Op != "put" && rec.Op != "delete" {
				return nil, nil, fmt.Errorf("%w: unknown operation at seq %d", ErrIntegrity, rec.Seq)
			}
			records = append(records, rec)
			l.prev = rec.Checksum
			l.nextSeq = rec.Seq + 1
		}
		if err := sc.Err(); err != nil {
			return nil, nil, err
		}
		if len(records) == 0 {
			return nil, nil, fmt.Errorf("%w: log is non-empty but has no valid records", ErrIntegrity)
		}
		last := records[len(records)-1]
		if head.Seq != last.Seq || !validMAC(head.RecordMAC, last.Checksum) {
			return nil, nil, fmt.Errorf("%w: head anchor does not match the last record", ErrIntegrity)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l.f = f
	return l, records, nil
}

func writeAnchor(path string, key []byte, seq uint64, recMAC string) error {
	head := anchor{Seq: seq, RecordMAC: recMAC, MAC: anchorMAC(key, seq, recMAC)}
	raw, err := json.Marshal(head)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Append assigns Seq, Prev and Checksum, then durably adds the record and
// advances the authenticated head anchor.
func (l *Log) Append(rec Record) (Record, error) {
	rec.Seq = l.nextSeq
	rec.Prev = l.prev
	rec.Checksum = recordMAC(l.key, rec)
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
	if err := writeAnchor(l.anchorPath, l.key, rec.Seq, rec.Checksum); err != nil {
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
