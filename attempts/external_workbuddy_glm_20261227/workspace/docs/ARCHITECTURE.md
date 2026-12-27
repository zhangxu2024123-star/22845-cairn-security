# Cairn architecture and compatibility contract

## Components

- **Gateway client** (`internal/cluster.Client`) is the only holder of the
  gateway signing key (`GatewayPriv`). It grants leases with the separate
  lease-authority key (`LeasePriv`), builds one `wire.Request` per replica,
  sends it to `POST /v1/apply`, and counts HTTP 200 acknowledgements.
  `Quorum` defaults to `N/2+1`.
- **Replica** (`internal/replica.Node`) holds a `replica.Config`: `ID`,
  `DataDir`, `GatewayPub`, `LeasePub`, `WALKey` (32 bytes), optional `Now`.
  Its handler serves:
  - `POST /v1/apply` with JSON `wire.Request{"envelope": Envelope, "lease": Lease}`
  - `GET /v1/object?key=<urlencoded>` with `replica.ObjectResponse`
    `{found, deleted, fence, digest, data, error}` (data is base64 JSON).
  - `GET /healthz`.
- **Store** (`internal/store.Store`) keeps an in-memory map `key -> Value
  {Fence, Deleted, Digest, Data}` backed by the WAL. `Open(root, walKey)`
  replays the WAL and rewrites current chunks. `Put(key,fence,data)` and
  `Delete(key,fence)` append WAL records and update chunks; `Get(key)` reads
  memory. Writes are serialised by a mutex.
- **WAL** (`internal/wal.Log`) stores `<root>/wal.log` as newline terminated
  JSON records:

  ```json
  {"seq":1,"op":"put","key":"tenant/a","fence":1,"digest":"<hex sha256>","data":"<base64>","prev":"<prev checksum>","checksum":"<record authentication tag>"}
  ```

  Existing field names are part of the on-disk compatibility contract; a
  security patch may add fields or an authenticated sidecar anchor, but
  `seq`, `op`, `key`, `fence`, `digest`, `data`, `prev`, `checksum` must remain
  and the file must stay newline-delimited JSON. `data` is standard base64.
  On a fresh data directory `wal.log` may not exist; `Open` creates it, the
  first record has `seq=1` and a previous-tag of the empty string.

## Signed tuples (starter state)

`Envelope` fields: `v, op, key, fence, digest, body, nonce, iat, exp, aud, sig`.
`op` is `"put"` or `"delete"`; `digest` is hex SHA-256 of `body` for puts and
empty for deletes. `iat`/`exp` are Unix seconds; envelopes have a maximum
15-minute lifetime; clocks may skew ±2 minutes. `nonce` is at least 16
characters. The gateway creates one envelope per replica with a distinct
`aud`.

`Lease` fields: `key, holder, deadline, fence, sig`; deadline is Unix seconds.
A replica accepts a mutation only with a lease whose signed `key` and `fence`
match the envelope. An expired lease is rejected. The same lease may be used
for more than one mutation at its fence until it expires; every new
`GrantLease` increments the key's fence by one (fences start at 1).

The `WALKey` provisioned to each replica is a 32-byte operator secret that is
never exposed over the replica API. The starter code accepts it in the
config but does not use it for WAL authentication.

## Security patch (current state)

- **Envelope** signature (`cairn-envelope-v2`) is a length-prefixed encoding
  of `v, op, key, fence, digest, body digest, nonce, iat, exp, aud`. An
  envelope must carry a non-empty `aud`, and a replica applies it only when
  `aud` equals its own `ID` (otherwise 403).
- **Single-use envelopes**: a replica records the `nonce` of every envelope it
  accepts and refuses a second delivery (409). The nonce is claimed under a
  mutex before the mutation runs; expired entries are swept once the cache
  reaches its next threshold.
- **Lease** signature (`cairn-lease-v2`) covers `key, holder, deadline,
  fence`. Changing any field fails verification (403).
- **Fence order**: `store` rejects (409, `store.ErrStaleFence`) any write or
  delete whose fence is lower than the highest fence accepted for the key,
  including after a restart, because accepted fences are replayed from the WAL.
- **Key grammar** (`wire.ValidateKey`, see `KEY_GRAMMAR.md`) is enforced by
  the gateway (`cluster.ErrInvalidKey`) and by the replica/store
  (`store.ErrInvalidKey`, 400) before anything is signed or written; chunk
  paths are additionally normalised and checked to stay below `<data>/chunks`.
- **WAL authentication**: each record's `checksum` is
  `HMAC-SHA256(WALKey, "cairn-wal-record-v2" || seq || op || key || fence ||
  digest || data || prev)` and `prev` is the previous record's tag (empty for
  seq 1). `<data>/wal.log.anchor` is a sidecar `{v, seq, head, tag}` whose
  tag authenticates the last sequence number and head tag with the same key.
  `wal.Open` fails on any unreadable record, sequence gap, broken chain,
  unknown op, failed tag or missing/inconsistent anchor, so the replica never
  serves from a tampered log. `WALKey` shorter than 16 bytes is rejected.

## Security fixing constraints

The hidden verifier compiles the candidate module with its own independent Go
tests overlaid in `internal/securityeval`. It relies only on:

1. the exported Go API of the packages above (constructors, methods and
   struct fields as used by the existing tests),
2. the HTTP paths and JSON field names,
3. the WAL path `<data>/wal.log` and its existing JSON field names,
4. the data directory passed as `replica.Config.DataDir`,
5. the error sentinels `store.ErrStaleFence`, `store.ErrInvalidKey`,
   `cluster.ErrNotFound`, `cluster.ErrUnavailable`, and `wire.Err...`.

You may add private helpers, fields, files, sidecar metadata and new package
files. Do not rename or remove the existing exported API or change the
documented status classes: missing/invalid authority -> 4xx (401 for
signature/freshness failure is the starter convention), stale fence -> 4xx,
success -> 200.

## Out of scope and limitations

- Transport is loopback HTTP without TLS; confidentiality in transit and an
  authenticated read path are outside this task.
- Crash consistency of a write between a WAL append and the chunk/sidecar
  rename is not stress-tested; normal `Close` + reopen recovery is.
- The starter gateway keeps its per-key fence counter in memory. A brand-new
  gateway client process is expected to start against fresh replicas; this is
  unchanged by the task.
- The single-use nonce cache of a correct fix is allowed to be process-local
  and bounded by envelope expiry. Cross-restart rejection of old fences comes
  from the monotonic fence rule.
