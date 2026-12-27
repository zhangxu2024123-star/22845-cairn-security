package wal_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"cairn.local/store/internal/wal"
)

func testKey() []byte { return bytes.Repeat([]byte{0x5a}, 32) }

func TestAppendAndReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wal.log")
	l, recs, err := wal.Open(path, testKey())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("fresh log returned %d records", len(recs))
	}
	r1, err := l.Append(wal.Record{Op: "put", Key: "tenant-a/x", Fence: 1, Digest: "ab", Data: []byte("one")})
	if err != nil {
		t.Fatalf("Append put: %v", err)
	}
	r2, err := l.Append(wal.Record{Op: "delete", Key: "tenant-a/x", Fence: 2})
	if err != nil {
		t.Fatalf("Append delete: %v", err)
	}
	if r1.Seq != 1 || r2.Seq != 2 {
		t.Fatalf("unexpected sequence: %d, %d", r1.Seq, r2.Seq)
	}
	if r2.Prev != r1.Checksum {
		t.Fatalf("record chain link was not set: prev=%q want=%q", r2.Prev, r1.Checksum)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	l, recs, err = wal.Open(path, testKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("reopen returned %d records, want 2", len(recs))
	}
	if recs[0].Op != "put" || string(recs[0].Data) != "one" || recs[1].Op != "delete" || recs[1].Fence != 2 {
		t.Fatalf("unexpected records after reopen: %+v", recs)
	}
	if _, err := l.Append(wal.Record{Op: "put", Key: "tenant-a/y", Fence: 1, Digest: "cd", Data: []byte("two")}); err != nil {
		t.Fatalf("Append after reopen: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, recs, err = wal.Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 || recs[2].Seq != 3 {
		t.Fatalf("reopened log did not contain appended record: %+v", recs)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("stat wal: %v", err)
	}
}

func TestOpenFailsClosedOnTailTamperingOrMissingAnchor(t *testing.T) {
	for _, change := range []string{"truncate", "append", "drop-anchor", "wrong-key"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "wal.log")
			l, _, err := wal.Open(path, testKey())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.Append(wal.Record{Op: "put", Key: "tenant/x", Fence: 1, Digest: "d", Data: []byte("v")}); err != nil {
				t.Fatal(err)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "truncate":
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, b[:len(b)/2], 0o600); err != nil {
					t.Fatal(err)
				}
			case "append":
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.WriteString("garbage\\n")
				_ = f.Close()
			case "drop-anchor":
				if err := os.Remove(path + ".head"); err != nil {
					t.Fatal(err)
				}
			case "wrong-key":
				if _, _, err := wal.Open(path, bytes.Repeat([]byte{0x11}, 32)); err == nil {
					t.Fatal("wrong key accepted")
				}
				return
			}
			if _, _, err := wal.Open(path, testKey()); err == nil {
				t.Fatal("tampered WAL accepted")
			}
		})
	}
}

func TestOpenRejectsShortKey(t *testing.T) {
	if _, _, err := wal.Open(filepath.Join(t.TempDir(), "wal.log"), []byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}
