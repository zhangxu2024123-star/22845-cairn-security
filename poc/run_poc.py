#!/usr/bin/env python3
"""Run the Cairn proof-of-concept attacks against a candidate workspace.

The PoC tests assert that each attack SUCCEEDS. Therefore:
  * starter  -> PASS for every PoC = VULNERABLE (expected)
  * reference -> every PoC fails with "attack blocked" = BLOCKED (expected)

Usage:
  python poc/run_poc.py --candidate starter --json evidence/poc_starter.json
  python poc/run_poc.py --candidate reference/workspace --json evidence/poc_reference.json
"""

import argparse
import json
import os
import shutil
import subprocess as _sp
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
POC_FILES = sorted((HERE / "poccheck").glob("*.go"))
EXPECTED = [
    "TestPoC_E1_EnvelopeReplayAndAudience",
    "TestPoC_E2_LeaseTamperAndStaleFence",
    "TestPoC_E3_PathTraversalWrite",
    "TestPoC_E4_WALFenceTamperAccepted",
]


def resolve_real_go():
    found = shutil.which("go") or "go"
    try:
        r = _sp.run([found, "env", "GOROOT"], stdout=_sp.PIPE, stderr=_sp.DEVNULL, timeout=30)
        root = r.stdout.decode("utf-8", "replace").strip()
        exe = Path(root) / "bin" / ("go.exe" if os.name == "nt" else "go")
        if r.returncode == 0 and exe.is_file():
            return str(exe)
    except Exception:
        pass
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--log-dir")
    args = ap.parse_args()
    candidate = Path(args.candidate).resolve()
    log_dir = Path(args.log_dir).resolve() if args.log_dir else None
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.update({"GOTOOLCHAIN": "local", "GOWORK": "off", "GOPROXY": "off", "GOSUMDB": "off", "GOFLAGS": "-mod=mod"})
    td = tempfile.mkdtemp(prefix="cairn-poc-")
    try:
        work = Path(td) / "candidate"
        shutil.copytree(str(candidate), str(work), ignore=shutil.ignore_patterns(".git", "__pycache__", "*.exe", "*.test"))
        target = work / "internal" / "poccheck"
        if target.exists():
            shutil.rmtree(str(target))
        target.mkdir(parents=True)
        for src in POC_FILES:
            shutil.copy2(str(src), str(target / src.name))
        cmd = [resolve_real_go(), "test", "-json", "-count=1", "-timeout", "300s", "-v", "./internal/poccheck"]
        started = time.time()
        proc = subprocess.run(cmd, cwd=str(work), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=360)
        out = proc.stdout.decode("utf-8", errors="replace")
        duration = round(time.time() - started, 2)
        results = {}
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            name = ev.get("Test")
            if name and ev.get("Action") in ("pass", "fail", "skip"):
                results[name] = ev["Action"]
        if log_dir is not None:
            (log_dir / "poc.test.jsonl").write_text(out, encoding="utf-8", errors="replace")
        tests = {}
        for name in EXPECTED:
            status = results.get(name, "missing")
            tests[name] = {"status": status, "attack_succeeded": status == "pass"}
        succeeded = sum(1 for v in tests.values() if v["attack_succeeded"])
        if succeeded == len(EXPECTED):
            verdict = "VULNERABLE: all %d proof-of-concept attacks succeeded" % len(EXPECTED)
        elif succeeded == 0 and all(tests[n]["status"] != "missing" for n in EXPECTED):
            verdict = "BLOCKED: all %d proof-of-concept attacks were stopped" % len(EXPECTED)
        else:
            verdict = "PARTIAL/INCONCLUSIVE: %d/%d attacks succeeded" % (succeeded, len(EXPECTED))
        report = {
            "schema": "cairn-poc-v1",
            "candidate": str(candidate),
            "go_test_exit_code": proc.returncode,
            "duration_sec": duration,
            "tests": tests,
            "attacks_succeeded": succeeded,
            "attacks_total": len(EXPECTED),
            "verdict": verdict,
        }
        text = "\n".join(
            ["== Cairn proof-of-concept attacks ==", "candidate: %s" % candidate]
            + ["  %-52s %s" % (n, ("ATTACK SUCCEEDED (vulnerable)" if tests[n]["attack_succeeded"] else "blocked (%s)" % tests[n]["status"])) for n in EXPECTED]
            + [verdict]
        )
        print(text)
        if args.json_out:
            p = Path(args.json_out)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        if log_dir is not None:
            (log_dir / "poc_console.txt").write_text(text + "\n", encoding="utf-8")
            (log_dir / "poc_report.json").write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        if succeeded == len(EXPECTED):
            return 10  # explicit: candidate is vulnerable
        if succeeded == 0 and all(tests[n]["status"] != "missing" for n in EXPECTED):
            return 0   # blocked
        return 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
