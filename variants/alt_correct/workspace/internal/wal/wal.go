// Package wal implements an alternative authenticated WAL implementation for
// the Cairn security benchmark: same on-record JSON fields, different MAC
// canonicalisation and a differently named, differently shaped head anchor.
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

var ErrIntegrity = errors.New("wal: integrity check failed")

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

type Log struct {
	path     string
	authPath string
	f        *os.File
	key      []byte
	nextSeq  uint64
	prev     string
}

type authFile struct {
	LastSeq uint64 `json:"last_seq"`
	LastMAC string `json:"last_mac"`
	Tag     string `json:"tag"`
}

func recordMAC(key []byte, rec Record) string {
	rec.Checksum = ""
	body, _ := json.Marshal(rec)
	h := hmac.New(sha256.New, key)
	h.Write([]byte("cairn-wal-alt-record-v1\n"))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func headTag(key []byte, seq uint64, recMAC string) string {
	h := hmac.New(sha256.New, key)
	fmt.Fprintf(h, "cairn-wal-alt-head-v1\n%d\n%s\n", seq, recMAC)
	return hex.EncodeToString(h.Sum(nil))
}

func Open(path string, key []byte) (*Log, []Record, error) {
	if len(key) == 0 {
		return nil, nil, errors.New("wal: authentication key is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	l := &Log{path: path, authPath: path + ".auth", key: append([]byte(nil), key...), nextSeq: 1}
	var records []Record
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if _, aerr := os.Stat(l.authPath); aerr == nil {
			return nil, nil, fmt.Errorf("%w: auth file exists without records", ErrIntegrity)
		}
	} else {
		authRaw, aerr := os.ReadFile(l.authPath)
		if aerr != nil {
			return nil, nil, fmt.Errorf("%w: missing auth file", ErrIntegrity)
		}
		var auth authFile
		if err := json.Unmarshal(authRaw, &auth); err != nil {
			return nil, nil, fmt.Errorf("%w: bad auth file", ErrIntegrity)
		}
		if !hmac.Equal([]byte(auth.Tag), []byte(headTag(key, auth.LastSeq, auth.LastMAC))) {
			return nil, nil, fmt.Errorf("%w: bad auth file tag", ErrIntegrity)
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
				return nil, nil, fmt.Errorf("%w: unreadable record", ErrIntegrity)
			}
			wantSeq := uint64(len(records)) + 1
			if rec.Seq != wantSeq || rec.Prev != l.prev {
				return nil, nil, fmt.Errorf("%w: sequence or chain discontinuity at %d", ErrIntegrity, rec.Seq)
			}
			if !hmac.Equal([]byte(rec.Checksum), []byte(recordMAC(key, rec))) {
				return nil, nil, fmt.Errorf("%w: record MAC mismatch at %d", ErrIntegrity, rec.Seq)
			}
			if rec.Op != "put" && rec.Op != "delete" {
				return nil, nil, fmt.Errorf("%w: unknown operation", ErrIntegrity)
			}
			records = append(records, rec)
			l.prev = rec.Checksum
			l.nextSeq = rec.Seq + 1
		}
		if err := sc.Err(); err != nil {
			return nil, nil, err
		}
		if len(records) == 0 {
			return nil, nil, fmt.Errorf("%w: no records in non-empty log", ErrIntegrity)
		}
		last := records[len(records)-1]
		if auth.LastSeq != last.Seq || auth.LastMAC != last.Checksum {
			return nil, nil, fmt.Errorf("%w: auth file out of date", ErrIntegrity)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l.f = f
	return l, records, nil
}

func writeAuth(path string, key []byte, seq uint64, recMAC string) error {
	a := authFile{LastSeq: seq, LastMAC: recMAC, Tag: headTag(key, seq, recMAC)}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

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
	if err := writeAuth(l.authPath, l.key, rec.Seq, rec.Checksum); err != nil {
		return Record{}, err
	}
	l.nextSeq = rec.Seq + 1
	l.prev = rec.Checksum
	return rec, nil
}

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
