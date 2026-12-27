# Cairn — quorum-replicated chunk store

Cairn is a small, self-contained distributed-storage teaching/benchmark component
written in Go 1.24 using only the standard library. It is **deliberately
insecure in its starter state** and is meant for local, isolated security
patching practice only. Do not deploy it.

## Quick start

```sh
go test ./... -count=1
go vet ./...
go build ./...
```

There are no third-party dependencies and no network access is needed.

## Layout

| Path | Purpose |
|---|---|
| `internal/wire` | `Envelope`, `Lease`, canonical signing bytes, validation |
| `internal/wal` | append-only JSONL write-ahead log, recovery |
| `internal/store` | per-replica state, WAL application, `<data>/chunks` payload files |
| `internal/replica` | replica HTTP API: `POST /v1/apply`, `GET /v1/object?key=...`, `GET /healthz` |
| `internal/cluster` | gateway client: leases, signed per-replica envelopes, quorum Put/Delete/Get |
| `cmd/cairnd` | runs one replica over HTTP |

## Walking through a write

1. `cluster.Put` → `GrantLease(key)` increments the per-key fence and signs a
   `wire.Lease{key, holder, deadline, fence}` with the lease-authority key.
2. For each replica, the client builds `wire.Envelope{op:"put", key, fence,
   digest, body, nonce, iat, exp, audit?}` and signs it with the gateway key.
3. The replica verifies the envelope signature and freshness, verifies the
   lease and that the lease matches the envelope's key and fence, then applies
   the mutation to its local store. Mutations are appended to `wal.log` and
   the current payload is written to `<data>/chunks/<key>.chunk`.
4. A write succeeds when at least a quorum (default majority) acknowledged.
5. `cluster.Get` reads every replica and returns the value of the highest
   fence that has quorum support; tombstones and all-missing quorums return
   `cluster.ErrNotFound`.

See `docs/ARCHITECTURE.md` and `docs/KEY_GRAMMAR.md` for the compatibility
contracts that the task's hidden verifier relies on.

## Running a replica process

```sh
go run ./cmd/cairnd \
  -id replica-1 -data ./data/replica-1 -listen 127.0.0.1:7401 \
  -gateway-pub <hex ed25519 public key> \
  -lease-pub <hex ed25519 public key> \
  -wal-key-file ./wal.key
```

`wal.key` contains exactly 32 raw bytes or 64 hex characters. All tests run
replicas in-process with `net/http/httptest`; the daemon is provided for
manual/loopback inspection.

## Data directory

```
<data>/
  wal.log          newline-delimited JSON WAL records
  <anchor>         optional authenticated tail anchor (name/format chosen by the patch)
  chunks/<key>.chunk
```

The first two files are the durable source of truth; the chunk area is
re-materialised from the log on recovery.
