// Package replica exposes one Cairn storage replica over HTTP. A replica
// accepts only gateway-signed mutation envelopes that carry a valid write
// lease, persists accepted mutations in its WAL, and serves point reads.
package replica

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"cairn.local/store/internal/store"
	"cairn.local/store/internal/wire"
)

// nonceSweepFloor is the smallest number of tracked nonces between two
// expiry sweeps of the replay cache.
const nonceSweepFloor = 1024

// Config describes one replica.
type Config struct {
	ID         string
	DataDir    string
	GatewayPub ed25519.PublicKey
	LeasePub   ed25519.PublicKey
	// WALKey is the per-node secret provisioned by the operator to
	// authenticate this replica's write-ahead log.
	WALKey []byte
	// Now is injectable for tests; nil means time.Now.
	Now func() time.Time
}

// ApplyResponse is the JSON reply to POST /v1/apply.
type ApplyResponse struct {
	OK    bool   `json:"ok"`
	Fence uint64 `json:"fence,omitempty"`
	Error string `json:"error,omitempty"`
}

// ObjectResponse is the JSON reply to GET /v1/object.
type ObjectResponse struct {
	Found   bool   `json:"found"`
	Deleted bool   `json:"deleted,omitempty"`
	Fence   uint64 `json:"fence,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Data    []byte `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Node is one running replica.
type Node struct {
	cfg Config
	st  *store.Store
	now func() time.Time

	// nonces remembers the nonces of envelopes this process has accepted,
	// mapped to the envelope expiry. A nonce is claimed under the mutex
	// before the mutation is applied, so concurrent deliveries of one
	// envelope result in at most one application.
	nonceMu sync.Mutex
	nonces  map[string]int64
	sweepAt int
}

// ErrReplay is returned when an envelope that was already applied on this
// replica is presented again.
var ErrReplay = errors.New("replica: envelope replay detected")

// New opens the replica's data directory. A WAL key that is missing or too
// short, or a WAL that fails authentication, makes New fail so that a
// tampered replica never serves.
func New(cfg Config) (*Node, error) {
	if cfg.ID == "" || cfg.DataDir == "" {
		return nil, errors.New("replica: ID and DataDir are required")
	}
	if len(cfg.GatewayPub) != ed25519.PublicKeySize || len(cfg.LeasePub) != ed25519.PublicKeySize {
		return nil, errors.New("replica: invalid authority public key")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	st, err := store.Open(cfg.DataDir, cfg.WALKey)
	if err != nil {
		return nil, err
	}
	return &Node{cfg: cfg, st: st, now: now, nonces: make(map[string]int64), sweepAt: nonceSweepFloor}, nil
}

// Close flushes and closes the replica's WAL.
func (n *Node) Close() error { return n.st.Close() }

// Handler returns the HTTP API of the replica:
//
//	POST /v1/apply   wire.Request
//	GET  /v1/object?key=...
//	GET  /healthz
func (n *Node) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/apply", n.handleApply)
	mux.HandleFunc("/v1/object", n.handleObject)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"replica": n.cfg.ID})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, ApplyResponse{Error: err.Error()})
}

func statusForWireError(err error) int {
	switch {
	case errors.Is(err, wire.ErrBadSignature), errors.Is(err, wire.ErrExpired), errors.Is(err, wire.ErrNotYetValid):
		return http.StatusUnauthorized
	default:
		return http.StatusBadRequest
	}
}

// claimNonce reserves the envelope nonce for this process. It returns false
// when the nonce was already used. Expired entries are removed whenever the
// cache has grown past its sweep threshold, keeping the cache bounded by the
// envelope lifetime.
func (n *Node) claimNonce(nonce string, expiresAt int64, now time.Time) bool {
	n.nonceMu.Lock()
	defer n.nonceMu.Unlock()
	if _, used := n.nonces[nonce]; used {
		return false
	}
	n.nonces[nonce] = expiresAt
	if len(n.nonces) >= n.sweepAt {
		until := now.Unix()
		for k, exp := range n.nonces {
			if exp <= until {
				delete(n.nonces, k)
			}
		}
		n.sweepAt = 2 * len(n.nonces)
		if n.sweepAt < nonceSweepFloor {
			n.sweepAt = nonceSweepFloor
		}
	}
	return true
}

func (n *Node) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(wire.MaxBodyBytes*2+64*1024))
	var req wire.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("decode request: %w", err))
		return
	}
	env := req.Envelope
	now := n.now()
	if err := wire.VerifyEnvelope(n.cfg.GatewayPub, env, now); err != nil {
		writeErr(w, statusForWireError(err), err)
		return
	}
	// The envelope is bound to this replica; one addressed elsewhere must not
	// be applied here even though its signature is valid.
	if env.Audience != n.cfg.ID {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%w: envelope addressed to %q, replica is %q", wire.ErrAudience, env.Audience, n.cfg.ID))
		return
	}
	if req.Lease == nil {
		writeErr(w, http.StatusForbidden, errors.New("a write lease is required"))
		return
	}
	if err := wire.VerifyLease(n.cfg.LeasePub, req.Lease, now); err != nil {
		writeErr(w, http.StatusForbidden, err)
		return
	}
	if req.Lease.Key != env.Key || req.Lease.Fence != env.Fence {
		writeErr(w, http.StatusForbidden, wire.ErrLeaseMismatch)
		return
	}
	// A signature is not a reason to trust the key: enforce the grammar
	// before anything touches the WAL or the filesystem.
	if err := store.ValidateKey(env.Key); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	// Single-use: an envelope that was already applied here is rejected.
	if !n.claimNonce(env.Nonce, env.ExpiresAt, now) {
		writeErr(w, http.StatusConflict, ErrReplay)
		return
	}
	var err error
	switch env.Op {
	case "put":
		err = n.st.Put(env.Key, env.Fence, env.Body)
	case "delete":
		err = n.st.Delete(env.Key, env.Fence)
	default:
		err = wire.ErrUnsupported
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrStaleFence):
			writeErr(w, http.StatusConflict, err)
		case errors.Is(err, store.ErrInvalidKey):
			writeErr(w, http.StatusBadRequest, err)
		default:
			writeErr(w, http.StatusInternalServerError, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, ApplyResponse{OK: true, Fence: env.Fence})
}

func (n *Node) handleObject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	key := r.URL.Query().Get("key")
	v, ok := n.st.Get(key)
	resp := ObjectResponse{}
	if ok {
		resp.Fence = v.Fence
		if v.Deleted {
			resp.Deleted = true
		} else {
			if wire.DigestHex(v.Data) != v.Digest {
				writeErr(w, http.StatusInternalServerError, errors.New("stored payload digest mismatch"))
				return
			}
			resp.Found = true
			resp.Digest = v.Digest
			resp.Data = v.Data
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
