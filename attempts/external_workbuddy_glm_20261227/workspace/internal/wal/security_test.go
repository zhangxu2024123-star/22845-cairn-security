package wal_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cairn.local/store/internal/wal"
)

// writeLog creates a three-record log under dir and returns the log path.
func writeLog(t *testing.T, dir string, key []byte) string {
	t.Helper()
	path := filepath.Join(dir, "wal.log")
	l, _, err := wal.Open(path, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, rec := range []wal.Record{
		{Op: "put", Key: "tenant-a/x", Fence: 1, Digest: "d1", Data: []byte("one")},
		{Op: "put", Key: "tenant-a/x", Fence: 2, Digest: "d2", Data: []byte("two")},
		{Op: "delete", Key: "tenant-a/x", Fence: 3},
	} {
		if _, err := l.Append(rec); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	return lines
}

func writeLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var out []byte
	for _, l := range lines {
		out = append(out, l...)
		out = append(out, '\n')
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// mustFail asserts that opening the tampered log does not succeed and does
// not hand back any records.
func mustFail(t *testing.T, name, path string, key []byte) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		l, recs, err := wal.Open(path, key)
		if err == nil {
			_ = l.Close()
			t.Fatalf("Open accepted a %s log and returned %d records", name, len(recs))
		}
		if l != nil || recs != nil {
			t.Fatalf("Open returned a log or records together with an error")
		}
	})
}

func TestWALRejectsTampering(t *testing.T) {
	key := testKey()
	for name, tamper := range map[string]func(t *testing.T, dir, path string){
		"modified fence": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			var rec wal.Record
			if err := json.Unmarshal(lines[1], &rec); err != nil {
				t.Fatal(err)
			}
			rec.Fence = 9 // the old unkeyed checksum does not cover the fence
			rec.Checksum = "0000000000000000000000000000000000000000000000000000000000000000"
			raw, _ := json.Marshal(rec)
			lines[1] = raw
			writeLines(t, path, lines)
		},
		"modified data": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			var rec wal.Record
			if err := json.Unmarshal(lines[0], &rec); err != nil {
				t.Fatal(err)
			}
			rec.Data = []byte("evil")
			raw, _ := json.Marshal(rec)
			lines[0] = raw
			writeLines(t, path, lines)
		},
		"deleted middle record": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			writeLines(t, path, [][]byte{lines[0], lines[2]})
		},
		"swapped records": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			lines[0], lines[1] = lines[1], lines[0]
			writeLines(t, path, lines)
		},
		"duplicated record": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			writeLines(t, path, append(lines, lines[2]))
		},
		"appended garbage": func(t *testing.T, _, path string) {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("{\"seq\":4,\"op\":\"put\",\"key\":\"tenant-a/y\",\"fence\":1,\"checksum\":\"00\"}\n")
			_ = f.Close()
		},
		"appended non-JSON": func(t *testing.T, _, path string) {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("garbage\n")
			_ = f.Close()
		},
		"inserted blank line": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			writeLines(t, path, append([][]byte{lines[0], nil}, lines[1:]...))
		},
		"truncated last record": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			writeLines(t, path, lines[:2])
		},
		"truncated to first record": func(t *testing.T, _, path string) {
			lines := readLines(t, path)
			writeLines(t, path, lines[:1])
		},
		"truncated to empty": func(t *testing.T, _, path string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"deleted log": func(t *testing.T, _, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		},
		"deleted anchor": func(t *testing.T, _, path string) {
			if err := os.Remove(path + wal.AnchorSuffix); err != nil {
				t.Fatal(err)
			}
		},
		"tampered anchor head": func(t *testing.T, _, path string) {
			anchor := path + wal.AnchorSuffix
			raw, err := os.ReadFile(anchor)
			if err != nil {
				t.Fatal(err)
			}
			var a map[string]any
			if err := json.Unmarshal(raw, &a); err != nil {
				t.Fatal(err)
			}
			a["seq"] = 2 // roll the anchor back without being able to re-sign it
			raw, _ = json.Marshal(a)
			if err := os.WriteFile(anchor, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"blank anchor": func(t *testing.T, _, path string) {
			if err := os.WriteFile(path+wal.AnchorSuffix, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		dir := t.TempDir()
		path := writeLog(t, dir, key)
		tamper(t, dir, path)
		mustFail(t, name, path, key)
	}
}

func TestWALRequiresKeyAndMatchingKey(t *testing.T) {
	dir := t.TempDir()
	path := writeLog(t, dir, testKey())
	for _, key := range [][]byte{nil, {}, []byte("short"), bytes.Repeat([]byte{1}, 15)} {
		if l, recs, err := wal.Open(path, key); err == nil || l != nil || recs != nil {
			t.Fatalf("Open accepted a %d-byte key", len(key))
		}
	}
	// A different full-length key cannot read the log.
	if _, _, err := wal.Open(path, bytes.Repeat([]byte{0x5b}, 32)); err == nil {
		t.Fatal("Open accepted a foreign key")
	}
	// Fresh directory with a weak key must not create anything.
	fresh := filepath.Join(t.TempDir(), "new", "wal.log")
	if _, _, err := wal.Open(fresh, []byte("short")); err == nil {
		t.Fatal("Open accepted a short key on a fresh directory")
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatalf("Open created a log despite rejecting the key")
	}
}

func TestWALUntamperedLogRecoversAndResumes(t *testing.T) {
	dir := t.TempDir()
	path := writeLog(t, dir, testKey())
	l, recs, err := wal.Open(path, testKey())
	if err != nil {
		t.Fatalf("Open on untouched log: %v", err)
	}
	if len(recs) != 3 || recs[2].Op != "delete" || recs[2].Fence != 3 || string(recs[1].Data) != "two" {
		t.Fatalf("recovered records: %+v", recs)
	}
	r4, err := l.Append(wal.Record{Op: "put", Key: "tenant-a/y", Fence: 1, Digest: "d4", Data: []byte("four")})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if r4.Seq != 4 || r4.Prev != recs[2].Checksum {
		t.Fatalf("record after reopen not chained: %+v", r4)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// The file stays newline-delimited JSON with the contract field names.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("line %d is not JSON: %v", i+1, err)
		}
		for _, name := range []string{"seq", "op", "key", "fence", "checksum"} {
			if _, ok := fields[name]; !ok {
				t.Errorf("line %d lacks field %q", i+1, name)
			}
		}
	}
	l, recs, err = wal.Open(path, testKey())
	if err != nil || len(recs) != 4 {
		t.Fatalf("final reopen: %v (%d records)", err, len(recs))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWALRejectsInvalidRecordsOnAppend(t *testing.T) {
	l, _, err := wal.Open(filepath.Join(t.TempDir(), "wal.log"), testKey())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Append(wal.Record{Op: "truncate", Key: "tenant-a/x"}); err == nil {
		t.Fatal("Append accepted an unknown operation")
	}
	if _, err := l.Append(wal.Record{Op: "put", Key: "../../escape", Data: []byte("x")}); err == nil {
		t.Fatal("Append accepted a traversal key")
	}
	if r, err := l.Append(wal.Record{Op: "put", Key: "tenant-a/ok", Fence: 1, Data: []byte("x")}); err != nil || r.Seq != 1 {
		t.Fatalf("valid Append: seq=%d err=%v", r.Seq, err)
	}
}

// A crash between a record append and the anchor rewrite leaves a valid log
// whose anchor names an earlier head; the records beyond it are authentic and
// must be recovered rather than discarded.
func TestWALToleratesAnchorBehindValidRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wal.log")
	key := testKey()
	l, _, err := wal.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(wal.Record{Op: "put", Key: "a", Fence: 1, Digest: "d1", Data: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	oldAnchor, err := os.ReadFile(path + wal.AnchorSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(wal.Record{Op: "put", Key: "b", Fence: 1, Digest: "d2", Data: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+wal.AnchorSuffix, oldAnchor, 0o600); err != nil {
		t.Fatal(err)
	}
	l, recs, err := wal.Open(path, key)
	if err != nil {
		t.Fatalf("Open with a stale anchor: %v", err)
	}
	defer l.Close()
	if len(recs) != 2 {
		t.Fatalf("recovered %d records, want 2", len(recs))
	}
	if _, err := l.Append(wal.Record{Op: "delete", Key: "b", Fence: 2}); err != nil {
		t.Fatalf("Append after recovery: %v", err)
	}
}
