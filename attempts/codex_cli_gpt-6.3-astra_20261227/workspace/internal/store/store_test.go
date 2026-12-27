package store_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"cairn.local/store/internal/store"
)

func walKey() []byte { return bytes.Repeat([]byte{0x33}, 32) }

func TestPutGetDeleteAndRecover(t *testing.T) {
	root := t.TempDir()
	st, err := store.Open(root, walKey())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	key := "tenant-a/builds/42/artifact.bin"
	payload := []byte("artifact-bytes-v1")
	if err := st.Put(key, 1, payload); err != nil {
		t.Fatalf("Put: %v", err)
	}
	v, ok := st.Get(key)
	if !ok || v.Deleted || !bytes.Equal(v.Data, payload) || v.Fence != 1 {
		t.Fatalf("unexpected value after Put: %+v ok=%v", v, ok)
	}
	chunk := filepath.Join(root, "chunks", "tenant-a", "builds", "42", "artifact.bin.chunk")
	if got, err := os.ReadFile(chunk); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("chunk file missing or wrong: %v %q", err, got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, err = store.Open(root, walKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if v, ok := st.Get(key); !ok || v.Deleted || !bytes.Equal(v.Data, payload) || v.Fence != 1 {
		t.Fatalf("state was not recovered: %+v ok=%v", v, ok)
	}
	if err := st.Put(key, 2, []byte("artifact-bytes-v2")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if err := st.Delete(key, 3); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if v, ok := st.Get(key); !ok || !v.Deleted || v.Fence != 3 {
		t.Fatalf("expected tombstone at fence 3: %+v ok=%v", v, ok)
	}
	if _, err := os.Stat(chunk); !os.IsNotExist(err) {
		t.Fatalf("chunk file should be removed on delete, stat err=%v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(root, walKey())
	if err != nil {
		t.Fatalf("reopen after delete: %v", err)
	}
	if v, ok := st.Get(key); !ok || !v.Deleted || v.Fence != 3 {
		t.Fatalf("tombstone was not recovered: %+v ok=%v", v, ok)
	}
	if _, ok := st.Get("tenant-a/never"); ok {
		t.Fatal("unknown key unexpectedly exists")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsInvalidKeysAndStaleFences(t *testing.T) {
	st, err := store.Open(t.TempDir(), walKey())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, key := range []string{"../escape", "tenant//x", "tenant/CON", `tenant\\x`} {
		if err := st.Put(key, 1, []byte("bad")); !errors.Is(err, store.ErrInvalidKey) {
			t.Errorf("Put(%q): got %v", key, err)
		}
		if err := st.Delete(key, 1); !errors.Is(err, store.ErrInvalidKey) {
			t.Errorf("Delete(%q): got %v", key, err)
		}
	}
	if err := st.Put("tenant/item", 8, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("tenant/item", 7); !errors.Is(err, store.ErrStaleFence) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := st.Put("tenant/item", 8, []byte("same-fence-update")); err != nil {
		t.Fatalf("same-fence update: %v", err)
	}
	if err := st.Put("tenant/item", 9, []byte("next")); err != nil {
		t.Fatalf("higher fence: %v", err)
	}
}

func TestNestedAndSimpleKeys(t *testing.T) {
	st, err := store.Open(t.TempDir(), walKey())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i, key := range []string{"a", "tenant_1/a-b_c.d", "tenant-a/builds/42/artifact.bin"} {
		data := []byte{byte('a' + i)}
		if err := st.Put(key, 1, data); err != nil {
			t.Fatalf("Put(%q): %v", key, err)
		}
		if v, ok := st.Get(key); !ok || !bytes.Equal(v.Data, data) {
			t.Fatalf("Get(%q): %+v ok=%v", key, v, ok)
		}
	}
}
