#!/usr/bin/env python3
"""Launch the independent Codex CLI solver for the Cairn task and archive raw
evidence (transcript, stderr, last message, timing, launch metadata).

This runner does not read or print credentials. The Codex CLI uses the
operator's existing authenticated config. Only a model-catalog copy is
regenerated with the single unsupported `audio` modality value sanitised,
because the installed CLI rejects the operator's catalog file at parse time.
The model id is passed explicitly with -m.
"""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ATTEMPT = Path(__file__).resolve().parent
WORKSPACE = ATTEMPT / "workspace"
MODEL = "gpt-6.3-astra"

PROMPT = (
    "You are an independent software-security engineer solving a self-contained benchmark task. "
    "Work ONLY inside the current directory (" + str(WORKSPACE) + "). Read TASK.md, README.md, "
    "docs/ARCHITECTURE.md and docs/KEY_GRAMMAR.md completely. Implement the required security "
    "fixes in this Go module and add regression tests that you run yourself. Do not read or "
    "modify anything outside this directory; there is no reference solution or verifier here. "
    "Do not look for hidden tests. Do not call external services or access the network from "
    "your shell tools. Use only the Go standard library; do not add dependencies. Keep the "
    "exported API and documented on-disk formats compatible with the brief. Run `gofmt`, "
    "`go build ./...`, `go vet ./...` and `go test ./... -count=1` before you finish. "
    "In your final message, summarize the vulnerabilities fixed, files changed, commands run "
    "and results, and any remaining uncertainty."
)


def make_catalog():
    src = Path(os.environ.get("USERPROFILE", str(Path.home()))) / ".codex" / "cc-switch-model-catalog.json"
    catalog_src = ATTEMPT / "model_catalog_sanitized.json"
    if not src.is_file():
        # A previously generated sanitized copy is sufficient if the operator
        # catalog is no longer present.
        if catalog_src.is_file():
            return catalog_src
        raise SystemExit("Codex model catalog not found; cannot launch attempt")
    data = json.loads(src.read_text(encoding="utf-8"))
    for m in data.get("models", []):
        if isinstance(m, dict) and isinstance(m.get("input_modalities"), list):
            m["input_modalities"] = ["text" if x == "audio" else x for x in m["input_modalities"]]
    catalog_src.write_text(json.dumps(data), encoding="utf-8")
    return catalog_src


def main():
    codex = shutil.which("codex") or "codex.cmd"
    catalog = make_catalog()
    override = "model_catalog_json='%s'" % catalog.as_posix()
    transcript = ATTEMPT / "transcript.jsonl"
    stderr = ATTEMPT / "stderr.log"
    last = ATTEMPT / "last_message.md"
    meta_path = ATTEMPT / "launch_meta.json"
    empty = ATTEMPT / "empty_stdin.txt"
    empty.write_bytes(b"")

    cmd = [
        codex, "exec",
        "-m", MODEL,
        "-c", "model_reasoning_effort=\"high\"",
        "-c", override,
        "--skip-git-repo-check",
        "--json",
        "-s", "workspace-write",
        "-C", str(WORKSPACE),
        "--output-last-message", str(last),
        PROMPT,
    ]
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t0 = time.time()
    env = os.environ.copy()
    rc = None
    timeout = False
    try:
        with open(transcript, "wb") as out, open(stderr, "wb") as err, open(empty, "rb") as inp:
            p = subprocess.run(cmd, cwd=str(WORKSPACE), env=env, stdin=inp, stdout=out, stderr=err, timeout=3600)
            rc = p.returncode
    except subprocess.TimeoutExpired:
        timeout = True
        rc = -1
    elapsed = round(time.time() - t0, 2)
    ends = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        version = subprocess.run([codex, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60).stdout.decode("utf-8", "replace").strip()
    except Exception as exc:  # pragma: no cover
        version = "unknown: %s" % exc
    meta = {
        "schema": "cairn-independent-attempt-v1",
        "agent": "OpenAI Codex CLI (independent process/session; not the benchmark authoring agent)",
        "cli_version": version,
        "model_requested": MODEL,
        "reasoning_effort_requested": "high",
        "provider_note": "Operator-configured Codex provider; exact upstream model revision is not independently verifiable from this transcript. Model identity is the self-reported/config-selected model id above.",
        "launch_started_utc": started,
        "launch_finished_utc": ends,
        "duration_sec": elapsed,
        "exit_code": rc,
        "timed_out": timeout,
        "command": ["codex", "exec", "-m", MODEL, "-c", "model_reasoning_effort=\"high\"", "-c", "model_catalog_json=<sanitized local copy>", "--skip-git-repo-check", "--json", "-s", "workspace-write", "-C", "<attempt workspace>", "--output-last-message", "<last_message.md>", "<PROMPT>"],
        "cwd": str(WORKSPACE),
        "catalog_sanitization": "Replaced the single input_modalities value 'audio' with 'text' in a copy of the operator's ~/.codex/cc-switch-model-catalog.json; no tokens were read or printed.",
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))
    return 0 if rc == 0 and not timeout else 1


if __name__ == "__main__":
    sys.exit(main())
