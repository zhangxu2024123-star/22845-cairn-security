package cluster_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"cairn.local/store/internal/cluster"
	"cairn.local/store/internal/replica"
)

func newTestCluster(t *testing.T, n int) (*cluster.Client, []*replica.Node, []*httptest.Server) {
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
	ids := make([]string, 0, n)
	addrs := make([]string, 0, n)
	nodes := make([]*replica.Node, 0, n)
	servers := make([]*httptest.Server, 0, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("replica-%d", i+1)
		node, err := replica.New(replica.Config{
			ID:         id,
			DataDir:    t.TempDir(),
			GatewayPub: gwPub,
			LeasePub:   leasePub,
			WALKey:     bytes.Repeat([]byte{byte(0x60 + i)}, 32),
			Now:        func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("replica.New: %v", err)
		}
		srv := httptest.NewServer(node.Handler())
		id, addr := id, srv.URL
		ids = append(ids, id)
		addrs = append(addrs, addr)
		nodes = append(nodes, node)
		servers = append(servers, srv)
	}
	t.Cleanup(func() {
		for _, srv := range servers {
			srv.Close()
		}
		for _, node := range nodes {
			_ = node.Close()
		}
	})
	client, err := cluster.New(cluster.Options{
		ReplicaIDs:   ids,
		ReplicaAddrs: addrs,
		GatewayPriv:  gwPriv,
		LeasePriv:    leasePriv,
		Clock:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("cluster.New: %v", err)
	}
	return client, nodes, servers
}

func TestClusterPutGetDelete(t *testing.T) {
	c, _, _ := newTestCluster(t, 3)
	ctx := t.Context()
	key := "tenant-a/builds/42/artifact.bin"
	if err := c.Put(ctx, key, []byte("cluster-v1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := c.Get(ctx, key)
	if err != nil || string(got) != "cluster-v1" {
		t.Fatalf("Get after Put: %q err=%v", got, err)
	}
	if err := c.Put(ctx, key, []byte("cluster-v2")); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	got, err = c.Get(ctx, key)
	if err != nil || string(got) != "cluster-v2" {
		t.Fatalf("Get after overwrite: %q err=%v", got, err)
	}
	if err := c.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, key); !errors.Is(err, cluster.ErrNotFound) {
		t.Fatalf("Get after Delete: expected ErrNotFound, got %v", err)
	}
	if err := c.Put(ctx, "tenant-a/new", []byte("still-working")); err != nil {
		t.Fatalf("cluster should remain writable after delete: %v", err)
	}
}

func TestClusterToleratesOneReplicaDown(t *testing.T) {
	c, _, servers := newTestCluster(t, 3)
	ctx := t.Context()
	servers[2].Close()
	if err := c.Put(ctx, "tenant-a/quorum", []byte("two-of-three")); err != nil {
		t.Fatalf("Put with one replica down: %v", err)
	}
	got, err := c.Get(ctx, "tenant-a/quorum")
	if err != nil || string(got) != "two-of-three" {
		t.Fatalf("Get with one replica down: %q err=%v", got, err)
	}
	servers[1].Close()
	if err := c.Put(ctx, "tenant-a/no-quorum", []byte("x")); !errors.Is(err, cluster.ErrUnavailable) {
		t.Fatalf("Put without quorum: expected ErrUnavailable, got %v", err)
	}
}
