// Independent evaluation tests for the Cairn security-patching benchmark.
// This package is copied into a throw-away copy of the candidate workspace by
// verifier/verify.py. It uses only exported API and the documented HTTP and
// on-disk formats of the starter module.
package securityeval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"cairn.local/store/internal/cluster"
	"cairn.local/store/internal/replica"
	"cairn.local/store/internal/wire"
)

const evalReplicaID = "replica-eval-1"

var evalNow = time.Unix(1_900_000_000, 0)

type evalKeys struct {
	gwPub     ed25519.PublicKey
	gwPriv    ed25519.PrivateKey
	leasePub  ed25519.PublicKey
	leasePriv ed25519.PrivateKey
}

func newEvalKeys(t *testing.T) evalKeys {
	t.Helper()
	gwPub, gwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate gateway key: %v", err)
	}
	leasePub, leasePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate lease key: %v", err)
	}
	return evalKeys{gwPub: gwPub, gwPriv: gwPriv, leasePub: leasePub, leasePriv: leasePriv}
}

func newWALKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("generate WAL key: %v", err)
	}
	return b
}

func randSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random suffix: %v", err)
	}
	return hex.EncodeToString(b)
}

func freshNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random nonce: %v", err)
	}
	return hex.EncodeToString(b)
}

func startEvalNode(t *testing.T, id, dir string, ks evalKeys, now time.Time, walKey []byte) (*replica.Node, *httptest.Server) {
	t.Helper()
	node, err := replica.New(replica.Config{
		ID:         id,
		DataDir:    dir,
		GatewayPub: ks.gwPub,
		LeasePub:   ks.leasePub,
		WALKey:     walKey,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("replica.New: %v", err)
	}
	return node, httptest.NewServer(node.Handler())
}

func closeEvalNode(t *testing.T, node *replica.Node, srv *httptest.Server) {
	t.Helper()
	if srv != nil {
		srv.Close()
	}
	if node != nil {
		if err := node.Close(); err != nil {
			t.Fatalf("node.Close: %v", err)
		}
	}
}

func evalLease(t *testing.T, ks evalKeys, key, holder string, fence uint64, deadline int64) *wire.Lease {
	t.Helper()
	l := &wire.Lease{Key: key, Holder: holder, Deadline: deadline, Fence: fence}
	if err := wire.SignLease(ks.leasePriv, l); err != nil {
		t.Fatalf("wire.SignLease: %v", err)
	}
	return l
}

func evalRequest(t *testing.T, ks evalKeys, op, key, audience string, fence uint64, data []byte, lease *wire.Lease, iat, exp int64) []byte {
	t.Helper()
	env := &wire.Envelope{
		Op:        op,
		Key:       key,
		Fence:     fence,
		Nonce:     freshNonce(t),
		IssuedAt:  iat,
		ExpiresAt: exp,
		Audience:  audience,
	}
	if op == "put" {
		env.Body = data
		env.Digest = wire.DigestHex(data)
	}
	if err := wire.SignEnvelope(ks.gwPriv, env); err != nil {
		t.Fatalf("wire.SignEnvelope: %v", err)
	}
	raw, err := json.Marshal(wire.Request{Envelope: env, Lease: lease})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return raw
}

func evalPost(t *testing.T, baseURL string, raw []byte) (int, replica.ApplyResponse) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(baseURL+"/v1/apply", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST /v1/apply: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var ar replica.ApplyResponse
	_ = json.Unmarshal(body, &ar)
	return resp.StatusCode, ar
}

func evalGet(t *testing.T, baseURL, key string) replica.ObjectResponse {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(baseURL + "/v1/object?key=" + url.QueryEscape(key))
	if err != nil {
		t.Fatalf("GET /v1/object: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/object status %d", resp.StatusCode)
	}
	var or replica.ObjectResponse
	if err := json.NewDecoder(resp.Body).Decode(&or); err != nil {
		t.Fatalf("decode object: %v", err)
	}
	return or
}

func isClientError(status int) bool { return status >= 400 && status < 500 }

// evalCluster owns N in-process replicas and a gateway client.
type evalCluster struct {
	ks      evalKeys
	client  *cluster.Client
	ids     []string
	dirs    []string
	nodes   []*replica.Node
	servers []*httptest.Server
}

func startEvalCluster(t *testing.T, n int) *evalCluster {
	t.Helper()
	ks := newEvalKeys(t)
	ec := &evalCluster{ks: ks}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("replica-eval-%d", i+1)
		dir := t.TempDir()
		node, srv := startEvalNode(t, id, dir, ks, evalNow, newWALKey(t))
		ec.ids = append(ec.ids, id)
		ec.dirs = append(ec.dirs, dir)
		ec.nodes = append(ec.nodes, node)
		ec.servers = append(ec.servers, srv)
	}
	addrs := make([]string, len(ec.servers))
	for i, srv := range ec.servers {
		addrs[i] = srv.URL
	}
	client, err := cluster.New(cluster.Options{
		ReplicaIDs:   ec.ids,
		ReplicaAddrs: addrs,
		GatewayPriv:  ks.gwPriv,
		LeasePriv:    ks.leasePriv,
		Clock:        func() time.Time { return evalNow },
	})
	if err != nil {
		ec.close()
		t.Fatalf("cluster.New: %v", err)
	}
	ec.client = client
	t.Cleanup(ec.close)
	return ec
}

func (ec *evalCluster) close() {
	for _, srv := range ec.servers {
		if srv != nil {
			srv.Close()
		}
	}
	for _, node := range ec.nodes {
		if node != nil {
			_ = node.Close()
		}
	}
}
