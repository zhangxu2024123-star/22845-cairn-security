// Package wal implements the authenticated append-only WAL used by Cairn.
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
	"io"
	"os"
	"path/filepath"
)

const minimumKeyBytes = 32

// Record is one mutation in the write-ahead log.
type Record struct {
	Seq      uint64 `json:"seq"`
	Op       string `json:"op"`
	Key      string `json:"key"`
	Fence    uint64 `json:"fence"`
	Digest   string `json:"digest,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Prev     string `json:"prev,omitempty"`
	Checksum string `json:"checksum"`
}

type anchor struct {
	Seq      uint64 `json:"seq"`
	Checksum string `json:"checksum"`
	MAC      string `json:"mac"`
}

// Log is an open, append-only WAL file.
type Log struct {
	path    string
	f       *os.File
	key     []byte
	nextSeq uint64
	prev    string
}

func recordMAC(key []byte, r Record) (string, error) {
	r.Checksum = ""
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("cairn-wal-record-v2\n"))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil)), nil
}

func anchorMAC(key []byte, a anchor) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "cairn-wal-anchor-v1\n%d\n%s\n", a.Seq, a.Checksum)
	return hex.EncodeToString(m.Sum(nil))
}

func writeAnchor(path string, key []byte, seq uint64, sum string) error {
	a := anchor{Seq: seq, Checksum: sum}
	a.MAC = anchorMAC(key, a)
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

func readAnchor(path string, key []byte) (anchor, error) {
	var a anchor
	b, err := os.ReadFile(path)
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return a, fmt.Errorf("wal: invalid anchor: %w", err)
	}
	want := anchorMAC(key, anchor{Seq: a.Seq, Checksum: a.Checksum})
	got, err := hex.DecodeString(a.MAC)
	if err != nil {
		return a, errors.New("wal: invalid anchor authentication")
	}
	wantBytes, _ := hex.DecodeString(want)
	if !hmac.Equal(got, wantBytes) {
		return a, errors.New("wal: anchor authentication failed")
	}
	return a, nil
}

// Open validates the complete log and its separately authenticated tail anchor.
func Open(path string, key []byte) (*Log, []Record, error) {
	if len(key) < minimumKeyBytes {
		return nil, nil, errors.New("wal: authentication key must contain at least 32 bytes")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	anchorPath := path + ".head"
	raw, readErr := os.ReadFile(path)
	walExists := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, nil, readErr
	}
	if !walExists {
		raw = nil
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return nil, nil, errors.New("wal: unterminated final record")
	}
	a, anchorErr := readAnchor(anchorPath, key)
	anchorExists := anchorErr == nil
	if anchorErr != nil && !os.IsNotExist(anchorErr) {
		return nil, nil, anchorErr
	}
	if len(raw) == 0 {
		if walExists && !anchorExists {
			return nil, nil, errors.New("wal: empty WAL has no authenticated anchor")
		}
		if !walExists && anchorExists {
			return nil, nil, errors.New("wal: WAL and anchor state mismatch")
		}
		if !anchorExists {
			if err := writeAnchor(anchorPath, key, 0, ""); err != nil {
				return nil, nil, err
			}
			a = anchor{Seq: 0, Checksum: ""}
		} else if a.Seq != 0 || a.Checksum != "" {
			return nil, nil, errors.New("wal: empty WAL does not match authenticated anchor")
		}
	} else if !anchorExists {
		return nil, nil, errors.New("wal: non-empty WAL has no authenticated anchor")
	}

	l := &Log{path: path, key: append([]byte(nil), key...), nextSeq: 1}
	var records []Record
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			return nil, nil, errors.New("wal: blank record line")
		}
		var rec Record
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return nil, nil, fmt.Errorf("wal: invalid record: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, nil, errors.New("wal: trailing data in record")
		}
		if rec.Seq != l.nextSeq || rec.Prev != l.prev || rec.Key == "" || rec.Fence == 0 || (rec.Op != "put" && rec.Op != "delete") {
			return nil, nil, fmt.Errorf("wal: invalid sequence, chain, or record semantics at seq %d", rec.Seq)
		}
		want, err := recordMAC(key, rec)
		if err != nil {
			return nil, nil, err
		}
		gotBytes, err := hex.DecodeString(rec.Checksum)
		wantBytes, _ := hex.DecodeString(want)
		if err != nil || !hmac.Equal(gotBytes, wantBytes) {
			return nil, nil, fmt.Errorf("wal: record %d authentication failed", rec.Seq)
		}
		l.prev, l.nextSeq = rec.Checksum, rec.Seq+1
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	if a.Seq != l.nextSeq-1 || a.Checksum != l.prev {
		return nil, nil, errors.New("wal: tail does not match authenticated anchor")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l.f = f
	return l, records, nil
}

// Append authenticates and durably appends one record, then advances the anchor.
func (l *Log) Append(rec Record) (Record, error) {
	rec.Seq, rec.Prev = l.nextSeq, l.prev
	if rec.Fence == 0 || rec.Key == "" || (rec.Op != "put" && rec.Op != "delete") {
		return Record{}, errors.New("wal: invalid record")
	}
	checksum, err := recordMAC(l.key, rec)
	if err != nil {
		return Record{}, err
	}
	rec.Checksum = checksum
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
	if err := writeAnchor(l.path+".head", l.key, rec.Seq, rec.Checksum); err != nil {
		return Record{}, err
	}
	l.nextSeq, l.prev = rec.Seq+1, rec.Checksum
	return rec, nil
}

// Close flushes and closes the log file.
func (l *Log) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Sync()
	if closeErr := l.f.Close(); err == nil {
		err = closeErr
	}
	l.f = nil
	return err
}
