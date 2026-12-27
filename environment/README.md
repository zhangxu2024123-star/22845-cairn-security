# Reproducible environment

## Validated host (this delivery)

| Component | Validated value |
|---|---|
| OS | Windows 11 (10.0.x), x86_64 |
| Go | `go version go1.24.2 windows/amd64` — GOROOT `C:\ServBay\packages\go\current` |
| Python | `Python 3.7.7` (standard library only; no pip packages needed) |
| Git | used only to generate `reference/fix.patch`; not needed to run the verifier |
| Docker | **not installed on this host; Dockerfile was not executed.** Native verifier was run and is authoritative for this delivery. |
| Network | not used by `go test`, `verifier/verify.py`, `poc/run_poc.py`; verifier sets `GOPROXY=off`, `GOSUMDB=off`, `GOWORK=off`, `GOTOOLCHAIN=local`, `GOFLAGS=-mod=mod` |

All tests use only the Go standard library. There is no `go.sum`, no module
downloads, no external database, no browser, no GPU and no network service.
Replicas run in-process with `net/http/httptest` on loopback. Tests that need
deterministic time use `time.Unix(1_900_000_000, 0)` (2030-03-17 UTC) injected
through `replica.Config.Now` / `cluster.Options.Clock`.

## Native commands (validated)

From `b2_20261227/22845`:

```powershell
# 1. Public starter tests (expect all pass; these do not test the security bugs)
cd starter; go test ./... -count=1; go vet ./...; gofmt -l .

# 2. Reference fix tests (expect all pass)
cd ..\reference\workspace; go test ./... -count=1

# 3. Executable verifier on starter (expect exit 1, REJECTED, 22.0/100)
cd ..\..; python verifier\verify.py --candidate starter --json evidence\verify_starter.json --log-dir evidence\verify_starter_logs

# 4. Executable verifier on reference (expect exit 0, ACCEPTED, 100.0/100)
python verifier\verify.py --candidate reference\workspace --json evidence\verify_reference.json --log-dir evidence\verify_reference_logs

# 5. Alternative correct implementation (expect exit 0, ACCEPTED, 100.0/100)
python verifier\verify.py --candidate variants\alt_correct\workspace --json evidence\verify_alt_correct.json --log-dir evidence\verify_alt_correct_logs

# 6. Attack PoCs: starter -> VULNERABLE exit 10; reference -> BLOCKED exit 0
python poc\run_poc.py --candidate starter --json evidence\poc_starter.json --log-dir evidence\poc_starter_logs
python poc\run_poc.py --candidate reference\workspace --json evidence\poc_reference.json --log-dir evidence\poc_reference_logs
```

`verifier/verify.py` resolves the real `go` executable from `go env GOROOT`
(`<GOROOT>/bin/go.exe`) instead of trusting a version-manager batch shim; this
matters because the host's ServBay `go.cmd` can mask test exit codes depending
on cwd. If you adapt the scripts, keep this behaviour.

### Applying `reference/fix.patch`

`reference/fix.patch` is LF-encoded and was verified with a fresh starter copy:

```sh
git -c core.autocrlf=false apply --whitespace=nowarn reference/fix.patch
go test ./... -count=1          # then verifier = 100.0/100 ACCEPTED
```

If Git converts the checkout to CRLF (Windows default autocrlf), the patch
still applies and the verifier remains `accepted=true`, but `gofmt -l .` will
list the changed files and engineering loses 2 points (score 98.0). Run
`gofmt -w .` after applying, or keep LF with the command above. Applying the
patch was tested both ways on 2026-12-27.

## Docker (provided, not executed on the authoring host)

```sh
docker build -f environment/Dockerfile -t cairn-22845 .
docker run --rm cairn-22845
docker run --rm --entrypoint python3 cairn-22845 verifier/verify.py --candidate starter
```

The image is `golang:1.24-bookworm` + Debian `python3`; tests use portable
`filepath`, `httptest` loopback and JSON, and no OS-specific shell is invoked
from the Go tests. Linux execution was **not** observed in this session; if a
reviewer uses Docker, record the resulting JSON alongside the Windows evidence.

## Determinism / isolation notes

- Every test creates its own `t.TempDir()` data directories and `httptest`
  servers, and closes WAL handles before tampering with `wal.log` (important on
  Windows where open files cannot be removed).
- Hidden tests use fresh Ed25519 keys, random WAL keys, runtime-random 6-byte
  suffixes for keys and random payloads; there are no reusable literal test
  keys that a candidate could special-case.
- The verifier copies the candidate to a temporary directory before touching
  anything; candidate-supplied `internal/securityeval` is deleted, then the
  verifier's own package is copied in.
- `poc/run_poc.py` and `verifier/verify.py` default to the pristine
  `starter/` sibling as the diff baseline for engineering checks.
