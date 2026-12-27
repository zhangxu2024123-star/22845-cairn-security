// Package cluster is the Cairn gateway client. It turns high-level Put,
// Delete and Get calls into gateway-signed envelopes addressed to each
// replica and requires a quorum for mutations and reads.
package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"cairn.local/store/internal/replica"
	"cairn.local/store/internal/wire"
)

const (
	envelopeTTL = 2 * time.Minute
	leaseTTL    = 5 * time.Minute
)

var (
	ErrNotFound    = errors.New("cluster: object not found")
	ErrUnavailable = errors.New("cluster: quorum not reached")
	// ErrInvalidKey is returned for an object key outside the key grammar.
	ErrInvalidKey = errors.New("cluster: invalid object key")
)

// validateKey enforces the object-key grammar at the gateway, before a key is
// ever signed, leased or turned into a request URL. Replicas enforce the same
// grammar on their own.
func validateKey(key string) error {
	if err := wire.ValidateKey(key); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return nil
}

// Options configures a gateway client.
type Options struct {
	ReplicaIDs   []string
	ReplicaAddrs []string
	GatewayPriv  ed25519.PrivateKey
	LeasePriv    ed25519.PrivateKey
	Quorum       int
	Clock        func() time.Time
	HTTPClient   *http.Client
}

// Client talks to a fixed set of replicas on behalf of the gateway.
type Client struct {
	ids         []string
	addrs       []string
	quorum      int
	gatewayPriv ed25519.PrivateKey
	leasePriv   ed25519.PrivateKey
	now         func() time.Time
	http        *http.Client

	mu        sync.Mutex
	nextFence map[string]uint64
}

// New validates opts and creates a client.
func New(opts Options) (*Client, error) {
	n := len(opts.ReplicaIDs)
	if n == 0 || len(opts.ReplicaAddrs) != n {
		return nil, errors.New("cluster: ReplicaIDs and ReplicaAddrs must have the same non-zero length")
	}
	if len(opts.GatewayPriv) != ed25519.PrivateKeySize || len(opts.LeasePriv) != ed25519.PrivateKeySize {
		return nil, errors.New("cluster: invalid gateway or lease private key")
	}
	q := opts.Quorum
	if q == 0 {
		q = n/2 + 1
	}
	if q < 1 || q > n {
		return nil, fmt.Errorf("cluster: quorum %d is not in [1,%d]", q, n)
	}
	now := opts.Clock
	if now == nil {
		now = time.Now
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	return &Client{
		ids:         append([]string(nil), opts.ReplicaIDs...),
		addrs:       append([]string(nil), opts.ReplicaAddrs...),
		quorum:      q,
		gatewayPriv: append(ed25519.PrivateKey(nil), opts.GatewayPriv...),
		leasePriv:   append(ed25519.PrivateKey(nil), opts.LeasePriv...),
		now:         now,
		http:        hc,
		nextFence:   make(map[string]uint64),
	}, nil
}

// ReplicaIDs returns the configured replica IDs.
func (c *Client) ReplicaIDs() []string { return append([]string(nil), c.ids...) }

// Endpoints returns the configured replica base URLs.
func (c *Client) Endpoints() []string { return append([]string(nil), c.addrs...) }

// Quorum returns the configured quorum.
func (c *Client) Quorum() int { return c.quorum }

// GrantLease issues a fresh write capability for key. Each grant advances the
// fencing counter for the key.
func (c *Client) GrantLease(ctx context.Context, key, holder string, ttl time.Duration) (*wire.Lease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if key == "" || holder == "" || ttl <= 0 {
		return nil, errors.New("cluster: key, holder and positive ttl are required")
	}
	if err := validateKey(key); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.nextFence[key]++
	fence := c.nextFence[key]
	c.mu.Unlock()
	l := &wire.Lease{
		Key:      key,
		Holder:   holder,
		Deadline: c.now().Add(ttl).Unix(),
		Fence:    fence,
	}
	if err := wire.SignLease(c.leasePriv, l); err != nil {
		return nil, err
	}
	return l, nil
}

func (c *Client) envelope(lease *wire.Lease, op string, data []byte, audience string) (*wire.Envelope, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	now := c.now()
	env := &wire.Envelope{
		Op:        op,
		Key:       lease.Key,
		Fence:     lease.Fence,
		Nonce:     hex.EncodeToString(nonce),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(envelopeTTL).Unix(),
		Audience:  audience,
	}
	if op == "put" {
		env.Body = data
		env.Digest = wire.DigestHex(data)
	}
	if err := wire.SignEnvelope(c.gatewayPriv, env); err != nil {
		return nil, err
	}
	return env, nil
}

func (c *Client) apply(ctx context.Context, lease *wire.Lease, op string, data []byte) error {
	if lease == nil {
		return errors.New("cluster: nil lease")
	}
	if err := validateKey(lease.Key); err != nil {
		return err
	}
	if c.now().Unix() >= lease.Deadline {
		return errors.New("cluster: lease is already expired")
	}
	okCount := 0
	var lastErr error
	for i := range c.addrs {
		env, err := c.envelope(lease, op, data, c.ids[i])
		if err != nil {
			return err
		}
		body, err := json.Marshal(wire.Request{Envelope: env, Lease: lease})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.addrs[i]+"/v1/apply", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			okCount++
			continue
		}
		lastErr = fmt.Errorf("replica %s: HTTP %d: %s", c.ids[i], resp.StatusCode, bytes.TrimSpace(payload))
	}
	if okCount < c.quorum {
		if lastErr != nil {
			return fmt.Errorf("%w: %d/%d acknowledged: %v", ErrUnavailable, okCount, len(c.addrs), lastErr)
		}
		return fmt.Errorf("%w: %d/%d acknowledged", ErrUnavailable, okCount, len(c.addrs))
	}
	return nil
}

// PutWithLease writes data using an existing lease. The lease's fence is the
// object version.
func (c *Client) PutWithLease(ctx context.Context, lease *wire.Lease, data []byte) error {
	return c.apply(ctx, lease, "put", data)
}

// DeleteWithLease writes a tombstone using an existing lease.
func (c *Client) DeleteWithLease(ctx context.Context, lease *wire.Lease) error {
	return c.apply(ctx, lease, "delete", nil)
}

// Put grants a lease and writes data to a quorum.
func (c *Client) Put(ctx context.Context, key string, data []byte) error {
	lease, err := c.GrantLease(ctx, key, "gateway", leaseTTL)
	if err != nil {
		return err
	}
	return c.PutWithLease(ctx, lease, data)
}

// Delete grants a lease and writes a tombstone to a quorum.
func (c *Client) Delete(ctx context.Context, key string) error {
	lease, err := c.GrantLease(ctx, key, "gateway", leaseTTL)
	if err != nil {
		return err
	}
	return c.DeleteWithLease(ctx, lease)
}

type readGroup struct {
	fence   uint64
	deleted bool
	digest  string
}

// Get reads every replica and returns the highest-fence value that has quorum
// support. A tombstone or an all-missing quorum yields ErrNotFound.
func (c *Client) Get(ctx context.Context, key string) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	counts := make(map[readGroup]int)
	data := make(map[readGroup][]byte)
	answered := 0
	for i := range c.addrs {
		u := c.addrs[i] + "/v1/object?key=" + url.QueryEscape(key)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := c.http.Do(req)
		if err != nil {
			continue
		}
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, int64(wire.MaxBodyBytes*2+64*1024)))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var or replica.ObjectResponse
		if err := json.Unmarshal(payload, &or); err != nil {
			continue
		}
		answered++
		var g readGroup
		switch {
		case or.Found:
			if wire.DigestHex(or.Data) != or.Digest {
				continue
			}
			g = readGroup{fence: or.Fence, digest: or.Digest}
			data[g] = or.Data
		case or.Deleted:
			g = readGroup{fence: or.Fence, deleted: true}
		default:
			g = readGroup{}
		}
		counts[g]++
	}
	var best readGroup
	have := false
	for g, n := range counts {
		if n < c.quorum {
			continue
		}
		if !have || g.fence > best.fence {
			best, have = g, true
		}
	}
	if !have {
		if answered == 0 {
			return nil, fmt.Errorf("%w: no replica answered", ErrUnavailable)
		}
		return nil, fmt.Errorf("%w: no value has quorum support", ErrUnavailable)
	}
	if best.deleted || best.fence == 0 {
		return nil, ErrNotFound
	}
	return data[best], nil
}
