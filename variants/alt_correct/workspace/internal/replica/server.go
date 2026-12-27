// Package replica exposes one Cairn storage replica over HTTP. A replica
// accepts only gateway-signed mutation envelopes that carry a valid write
// lease, persists accepted mutations in its WAL, and serves point reads.
package replica

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"cairn.local/store/internal/store"
	"cairn.local/store/internal/wire"
)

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

	// mu serialises nonce admission with the state transition so a captured
	// envelope cannot be admitted twice by concurrent requests.
	mu   sync.Mutex
	seen map[string]int64 // nonce -> envelope expiry (unix seconds)
}

// New opens the replica's data directory.
func New(cfg Config) (*Node, error) {
	if cfg.ID == "" || cfg.DataDir == "" {
		return nil, errors.New("replica: ID and DataDir are required")
	}
	if len(cfg.GatewayPub) != ed25519.PublicKeySize || len(cfg.LeasePub) != ed25519.PublicKeySize {
		return nil, errors.New("replica: invalid authority public key")
	}
	if len(cfg.WALKey) != 32 {
		return nil, errors.New("replica: WALKey must be exactly 32 bytes")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	st, err := store.Open(cfg.DataDir, cfg.WALKey)
	if err != nil {
		return nil, err
	}
	return &Node{cfg: cfg, st: st, now: now, seen: make(map[string]int64)}, nil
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
	if env.Audience != n.cfg.ID {
		writeErr(w, http.StatusForbidden, errors.New("envelope is addressed to another replica"))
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
	n.mu.Lock()
	defer n.mu.Unlock()
	sigSum := sha256.Sum256(env.Sig)
	seenKey := hex.EncodeToString(sigSum[:])
	if _, used := n.seen[seenKey]; used {
		writeErr(w, http.StatusConflict, errors.New("envelope nonce was already used"))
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
	nowUnix := now.Unix()
	for nonce, exp := range n.seen {
		if exp <= nowUnix {
			delete(n.seen, nonce)
		}
	}
	n.seen[seenKey] = env.ExpiresAt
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
