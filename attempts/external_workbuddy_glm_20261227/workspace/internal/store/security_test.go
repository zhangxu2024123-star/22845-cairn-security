package store_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cairn.local/store/internal/store"
)

func countRecords(t *testing.T, root string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "wal.log"))
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(bytes.Fields(raw))
}

func TestStoreRejectsStaleFence(t *testing.T) {
	root := t.TempDir()
	st, err := store.Open(root, walKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put("tenant-a/f", 1, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	// The lease owner may write again under the same fence.
	if err := st.Put("tenant-a/f", 1, []byte("v1b")); err != nil {
		t.Fatalf("same-fence write rejected: %v", err)
	}
	if err := st.Put("tenant-a/f", 2, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		fence uint64
		op    string
	}{
		{1, "put"}, {0, "put"}, {1, "delete"},
	} {
		before := countRecords(t, root)
		var err error
		if bad.op == "put" {
			err = st.Put("tenant-a/f", bad.fence, []byte("stale"))
		} else {
			err = st.Delete("tenant-a/f", bad.fence)
		}
		if !errors.Is(err, store.ErrStaleFence) {
			t.Fatalf("%s at fence %d: got %v, want ErrStaleFence", bad.op, bad.fence, err)
		}
		if after := countRecords(t, root); after != before {
			t.Fatalf("rejected %s at fence %d wrote a WAL record (%d -> %d)", bad.op, bad.fence, before, after)
		}
		v, _ := st.Get("tenant-a/f")
		if v.Fence != 2 || string(v.Data) != "v2" {
			t.Fatalf("rejected mutation changed state: %+v", v)
		}
	}
	// A tombstone fences later writes just like a value.
	if err := st.Delete("tenant-a/f", 3); err != nil {
		t.Fatal(err)
	}
	if err := st.Put("tenant-a/f", 2, []byte("zombie")); !errors.Is(err, store.ErrStaleFence) {
		t.Fatalf("put below tombstone: got %v, want ErrStaleFence", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// The accepted fence survives a restart.
	st, err = store.Open(root, walKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	if err := st.Put("tenant-a/f", 1, []byte("after-restart")); !errors.Is(err, store.ErrStaleFence) {
		t.Fatalf("stale fence after restart: got %v, want ErrStaleFence", err)
	}
	if err := st.Delete("tenant-a/f", 2); !errors.Is(err, store.ErrStaleFence) {
		t.Fatalf("stale delete after restart: got %v, want ErrStaleFence", err)
	}
	v, ok := st.Get("tenant-a/f")
	if !ok || !v.Deleted || v.Fence != 3 {
		t.Fatalf("tombstone lost after stale writes: %+v ok=%v", v, ok)
	}
	if err := st.Put("tenant-a/f", 4, []byte("new-owner")); err != nil {
		t.Fatalf("advancing fence after restart: %v", err)
	}
}

func TestStoreRejectsInvalidKeysWithoutSideEffects(t *testing.T) {
	root := t.TempDir()
	st, err := store.Open(root, walKey())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Put("tenant-a/live", 1, []byte("keep")); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"../escape", "../../escape", "tenant/../../escape", `..\..\escape`, `C:\escape`, "/abs",
		"tenant//x", "tenant/x/", "tenant/x.", ".", "..", "tenant/CON", "tenant/x:stream", "tenant/x\x00y",
	} {
		before := countRecords(t, root)
		if err := st.Put(key, 1, []byte("x")); !errors.Is(err, store.ErrInvalidKey) {
			t.Errorf("Put(%q): got %v, want ErrInvalidKey", key, err)
		}
		if err := st.Delete(key, 1); !errors.Is(err, store.ErrInvalidKey) {
			t.Errorf("Delete(%q): got %v, want ErrInvalidKey", key, err)
		}
		if after := countRecords(t, root); after != before {
			t.Errorf("invalid key %q produced a WAL record", key)
		}
	}
	// Nothing may exist outside <root>/chunks.
	parentEntries, err := os.ReadDir(filepath.Dir(root))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range parentEntries {
		if e.Name() != filepath.Base(root) {
			t.Errorf("unexpected entry created next to the data directory: %q", e.Name())
		}
	}
	chunks := filepath.Join(root, "chunks")
	if err := filepath.Walk(chunks, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, "tenant-a"+string(filepath.Separator)+"live.chunk") {
			t.Errorf("unexpected chunk file %q", p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	v, ok := st.Get("tenant-a/live")
	if !ok || string(v.Data) != "keep" {
		t.Fatalf("live value disturbed: %+v ok=%v", v, ok)
	}
}

func TestStoreRejectsWeakOrWrongWALKey(t *testing.T) {
	root := t.TempDir()
	for _, key := range [][]byte{nil, {}, []byte("too-short")} {
		if st, err := store.Open(root, key); err == nil || st != nil {
			t.Fatalf("store.Open accepted a %d-byte WAL key", len(key))
		}
	}
	st, err := store.Open(root, walKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put("tenant-a/k", 1, []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err := store.Open(root, bytes.Repeat([]byte{0x34}, 32)); err == nil || st != nil {
		t.Fatal("store.Open recovered the WAL with a different key")
	}
	if st, err := store.Open(root, []byte("short")); err == nil || st != nil {
		t.Fatal("store.Open recovered the WAL with a short key")
	}
	// Tampering with the authoritative fence is detected on restart.
	path := filepath.Join(root, "wal.log")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(`"fence":1`), []byte(`"fence":9`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := store.Open(root, walKey()); err == nil || st != nil {
		t.Fatal("store.Open recovered a WAL whose fence was edited")
	}
}

func TestStoreRejectsUnauthenticatedLegacyLog(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	// A log line in the legacy format (unkeyed SHA-256, no anchor) must not
	// be replayed, even when it names a plausible object.
	line := `{"seq":1,"op":"put","key":"tenant-a/legacy","fence":1,"digest":"x","data":"eA==","prev":"","checksum":"00"}`
	if err := os.WriteFile(filepath.Join(root, "wal.log"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := store.Open(root, walKey()); err == nil || st != nil {
		t.Fatal("store.Open replayed an unauthenticated record")
	}
}

func TestStoreRehydratesChunksFromAuthenticLog(t *testing.T) {
	root := t.TempDir()
	st, err := store.Open(root, walKey())
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{"a", "tenant_1/a-b_c.d", "tenant-a/builds/42/artifact.v1.bin", "TENANT_01/7-notes/2026.12.27"}
	for i, key := range keys {
		if err := st.Put(key, uint64(i+1), []byte(key)); err != nil {
			t.Fatalf("Put(%q): %v", key, err)
		}
	}
	if err := st.Delete(keys[0], 9); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Lose the chunk area entirely: the log alone must rebuild it.
	if err := os.RemoveAll(filepath.Join(root, "chunks")); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(root, walKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	for i, key := range keys[1:] {
		v, ok := st.Get(key)
		if !ok || string(v.Data) != key || v.Fence != uint64(i+2) {
			t.Fatalf("Get(%q) after rehydration: %+v ok=%v", key, v, ok)
		}
		p := filepath.Join(append([]string{root, "chunks"}, strings.Split(key, "/")...)...) + ".chunk"
		if got, err := os.ReadFile(p); err != nil || string(got) != key {
			t.Fatalf("chunk %q not rehydrated: %v %q", p, err, got)
		}
	}
	if v, ok := st.Get(keys[0]); !ok || !v.Deleted {
		t.Fatalf("tombstone not recovered: %+v ok=%v", v, ok)
	}
	// Continue appending on the recovered log and reopen once more.
	if err := st.Put(keys[1], 7, []byte("more")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(root, walKey())
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := st.Get(keys[1]); string(v.Data) != "more" {
		t.Fatalf("append after recovery was lost: %+v", v)
	}
	_ = st.Close()
}
