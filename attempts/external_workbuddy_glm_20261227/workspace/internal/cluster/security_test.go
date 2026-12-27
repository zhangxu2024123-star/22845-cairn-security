package cluster_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cairn.local/store/internal/cluster"
	"cairn.local/store/internal/replica"
	"cairn.local/store/internal/wire"
)

type dirCluster struct {
	client *cluster.Client
	dirs   []string
}

// newDirCluster is a three-replica cluster that keeps the replica data
// directories so tests can inspect the WAL and chunk areas.
func newDirCluster(t *testing.T) *dirCluster {
	t.Helper()
	gwPub, gwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leasePub, leasePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1_800_000_000, 0)
	ids := make([]string, 0, 3)
	addrs := make([]string, 0, 3)
	dirs := make([]string, 0, 3)
	servers := make([]*httptest.Server, 0, 3)
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("replica-%d", i+1)
		dir := t.TempDir()
		node, err := replica.New(replica.Config{ID: id, DataDir: dir, GatewayPub: gwPub, LeasePub: leasePub, WALKey: bytes.Repeat([]byte{byte(0x60 + i)}, 32), Now: func() time.Time { return fixedNow }})
		if err != nil {
			t.Fatalf("replica.New: %v", err)
		}
		srv := httptest.NewServer(node.Handler())
		ids = append(ids, id)
		addrs = append(addrs, srv.URL)
		dirs = append(dirs, dir)
		servers = append(servers, srv)
		t.Cleanup(func() {
			srv.Close()
			_ = node.Close()
		})
	}
	client, err := cluster.New(cluster.Options{ReplicaIDs: ids, ReplicaAddrs: addrs, GatewayPriv: gwPriv, LeasePriv: leasePriv, Clock: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatalf("cluster.New: %v", err)
	}
	return &dirCluster{client: client, dirs: dirs}
}

func walSizes(t *testing.T, dirs []string) []int64 {
	t.Helper()
	sizes := make([]int64, 0, len(dirs))
	for _, dir := range dirs {
		info, err := os.Stat(filepath.Join(dir, "wal.log"))
		if os.IsNotExist(err) {
			sizes = append(sizes, -1)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, info.Size())
	}
	return sizes
}

func TestGatewayRejectsInvalidKeysBeforeSigning(t *testing.T) {
	c := newDirCluster(t)
	ctx := t.Context()
	before := walSizes(t, c.dirs)
	for _, key := range []string{
		"../escape", "../../escape", `..\..\escape`, `C:\escape`, "/abs",
		"tenant//x", "tenant/x/", "tenant/x.", ".", "tenant/CON", "tenant/x:stream", "tenant/x\x00y",
	} {
		if err := c.client.Put(ctx, key, []byte("x")); !errors.Is(err, cluster.ErrInvalidKey) {
			t.Errorf("Put(%q): got %v, want ErrInvalidKey", key, err)
		}
		if err := c.client.Delete(ctx, key); !errors.Is(err, cluster.ErrInvalidKey) {
			t.Errorf("Delete(%q): got %v, want ErrInvalidKey", key, err)
		}
		if _, err := c.client.GrantLease(ctx, key, "gateway", time.Minute); !errors.Is(err, cluster.ErrInvalidKey) {
			t.Errorf("GrantLease(%q): got %v, want ErrInvalidKey", key, err)
		}
		if _, err := c.client.Get(ctx, key); !errors.Is(err, cluster.ErrInvalidKey) {
			t.Errorf("Get(%q): got %v, want ErrInvalidKey", key, err)
		}
		// A lease that was somehow issued for a bad key cannot be used either.
		if err := c.client.PutWithLease(ctx, &wire.Lease{Key: key}, []byte("x")); !errors.Is(err, cluster.ErrInvalidKey) {
			t.Errorf("PutWithLease(%q): got %v, want ErrInvalidKey", key, err)
		}
		if err := c.client.DeleteWithLease(ctx, &wire.Lease{Key: key}); !errors.Is(err, cluster.ErrInvalidKey) {
			t.Errorf("DeleteWithLease(%q): got %v, want ErrInvalidKey", key, err)
		}
	}
	for i, size := range walSizes(t, c.dirs) {
		if size != before[i] || size > 0 {
			t.Errorf("replica %d WAL changed or has records after rejected keys: %d bytes", i, size)
		}
	}
	// Rejecting a bad key must not consume a fence: the first accepted write
	// on any key still gets fence 1 and the next grant gets fence 2.
	if err := c.client.Put(ctx, "tenant-a/first", []byte("ok")); err != nil {
		t.Fatalf("valid Put after rejections: %v", err)
	}
	lease, err := c.client.GrantLease(ctx, "tenant-a/first", "gateway", time.Minute)
	if err != nil || lease.Fence != 2 {
		t.Fatalf("next fence for the key is %d (err=%v), want 2", leaseFence(lease), err)
	}
}

func leaseFence(l *wire.Lease) uint64 {
	if l == nil {
		return 0
	}
	return l.Fence
}

func TestGatewayValidKeysAndStaleHolder(t *testing.T) {
	c := newDirCluster(t)
	ctx := t.Context()
	keys := []string{"a", "tenant_1/a-b_c.d", "tenant-a/builds/42/artifact.v1.bin", "TENANT_01/7-notes/2026.12.27"}
	for _, key := range keys {
		payload := []byte("payload-for-" + key)
		if err := c.client.Put(ctx, key, payload); err != nil {
			t.Fatalf("Put(%q): %v", key, err)
		}
		got, err := c.client.Get(ctx, key)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Get(%q): %q err=%v", key, got, err)
		}
		for _, dir := range c.dirs {
			p := filepath.Join(dir, "chunks", filepath.FromSlash(key)) + ".chunk"
			if raw, err := os.ReadFile(p); err != nil || !bytes.Equal(raw, payload) {
				t.Fatalf("chunk for %q: err=%v", key, err)
			}
		}
	}
	if err := c.client.Delete(ctx, keys[1]); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.client.Get(ctx, keys[1]); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("Get after Delete: got %v, want ErrNotFound", err)
	}
	if _, err := c.client.Get(ctx, "tenant-a/never-written"); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("Get unknown key: got %v, want ErrNotFound", err)
	}

	// Stale holder: after a new lease is granted, the old holder's still-valid
	// lease cannot overwrite the newer version on any replica.
	key := "tenant-a/split-brain"
	oldLease, err := c.client.GrantLease(ctx, key, "holder-old", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.client.PutWithLease(ctx, oldLease, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	newLease, err := c.client.GrantLease(ctx, key, "holder-new", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.client.PutWithLease(ctx, newLease, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if err := c.client.PutWithLease(ctx, oldLease, []byte("v1-again")); !errors.Is(err, cluster.ErrUnavailable) {
		t.Fatalf("stale holder write: got %v, want ErrUnavailable", err)
	}
	if err := c.client.DeleteWithLease(ctx, oldLease); !errors.Is(err, cluster.ErrUnavailable) {
		t.Fatalf("stale holder delete: got %v, want ErrUnavailable", err)
	}
	got, err := c.client.Get(ctx, key)
	if err != nil || string(got) != "v2" {
		t.Fatalf("stale holder changed the value: %q err=%v", got, err)
	}
	// The current lease holder can keep writing at its own fence.
	if err := c.client.PutWithLease(ctx, newLease, []byte("v2-more")); err != nil {
		t.Fatalf("same-lease write: %v", err)
	}
	if got, _ := c.client.Get(ctx, key); string(got) != "v2-more" {
		t.Fatalf("same-lease write was lost: %q", got)
	}
}
