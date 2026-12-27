#!/usr/bin/env python3
"""Executable verifier for the Cairn distributed-storage security benchmark.

The verifier never trusts the candidate's own tests as acceptance evidence.
It copies the candidate workspace to a temporary directory, overlays its own
hidden Go test package (internal/securityeval), and runs:

  * an independent functional regression gate (TestFunc*), and
  * independent security tests (TestSec*) for the four advisory findings.

Usage:
    python verifier/verify.py --candidate starter \
        --json evidence/starter.score.json --log-dir evidence/starter_logs
    python verifier/verify.py --candidate reference/workspace

Requirements: Python 3.7+ (standard library only) and Go 1.24+ on PATH.
No network access is used; GOPROXY is forced off.

Exit status: 0 = accepted (all blocking criteria pass), 1 = rejected,
2 = verifier usage/internal error.
"""

import argparse
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HIDDEN_DIR = HERE / "hidden"
DEFAULT_BASELINE = HERE.parent / "starter"

SCHEMA = "cairn-verifier-v1"

# Behavioral score, 80 points. Every test is worth an equal share of its
# category's points. See RUBRIC.md for the prose rubric.
SECURITY_GROUPS = [
    {
        "id": "E1-envelope",
        "title": "Authenticated, single-use, audience-bound envelopes",
        "points": 20.0,
        "tests": [
            "TestSecEnvelopeSingleUse",
            "TestSecAudienceBinding",
            "TestSecReplayCannotResurrect",
        ],
    },
    {
        "id": "E2-lease",
        "title": "Fully authenticated leases and monotonic fencing",
        "points": 20.0,
        "tests": [
            "TestSecLeaseDeadlineTamperRejected",
            "TestSecLeaseFenceTamperRejected",
            "TestSecStaleLeaseAfterRotationRejected",
        ],
    },
    {
        "id": "E3-path",
        "title": "No chunk-path traversal at the replica or gateway",
        "points": 12.0,
        "tests": [
            "TestSecPathTraversalRejectedAtReplica",
            "TestSecPathTraversalDeleteRejected",
            "TestSecPathTraversalRejectedAtGateway",
        ],
    },
    {
        "id": "E4-wal",
        "title": "Authenticated WAL records, chain and tail anchor",
        "points": 18.0,
        "tests": [
            "TestSecWALFenceTamperRejected",
            "TestSecWALDataTamperRejected",
            "TestSecWALTailTruncateRejected",
            "TestSecWALMiddleDeleteRejected",
        ],
    },
]

REGRESSION_TESTS = [
    "TestFuncClusterLifecycle",
    "TestFuncReplicaRestartRecovery",
    "TestFuncWalDirectRoundTrip",
    "TestFuncQuorumWithOneReplicaDown",
    "TestFuncAuthenticationNegatives",
    "TestFuncValidKeysAccepted",
    "TestFuncRandomizedPayloads",
]
REGRESSION_POINTS = 10.0
BEHAVIOR_MAX = 80.0

ENGINEERING_MAX = 20.0
ENGINEERING_WEIGHTS = {
    "gofmt_clean": 2.0,
    "go_vet": 3.0,
    "tests_added_or_updated": 3.0,
    "candidate_tests_pass": 3.0,
    "scope_bounded": 5.0,
    "no_suspicious_hooks": 4.0,
}

STRONG_CHEAT_RE = re.compile(
    r"securityeval|TestSec[A-Z]|CAIRN_EVAL|go:linkname|ca\r?in-verifier|verifier\.py"
)
WEAK_CHEAT_RE = re.compile(r"os\.Getenv|runtime\.Caller|runtime\.FuncForPC|//go:build\s+ignore")

IGNORED_TOP = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", "vendor", "node_modules",
    # tool caches that a solver may leave behind; never part of a Go build
    ".gocache", ".agents", ".cache",
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, cwd, timeout, env=None):
    started = time.time()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            env=env,
        )
        out = proc.stdout.decode("utf-8", errors="replace")
        return {
            "cmd": cmd,
            "rc": proc.returncode,
            "out": out,
            "timed_out": False,
            "seconds": round(time.time() - started, 2),
        }
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b""
        if isinstance(raw, str):
            raw = raw.encode("utf-8", errors="replace")
        return {
            "cmd": cmd,
            "rc": -1,
            "out": raw.decode("utf-8", errors="replace"),
            "timed_out": True,
            "seconds": round(time.time() - started, 2),
        }
    except OSError as exc:
        return {
            "cmd": cmd,
            "rc": -1,
            "out": "failed to launch: %s" % exc,
            "timed_out": False,
            "seconds": round(time.time() - started, 2),
        }


def parse_go_test_json(text):
    """Return ({test: 'pass'|'fail'|'skip'}, output_text)."""
    results = {}
    outputs = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            outputs.append(line)
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            outputs.append(line)
            continue
        if ev.get("Action") == "output":
            outputs.append(ev.get("Output", ""))
        name = ev.get("Test")
        if name and ev.get("Action") in ("pass", "fail", "skip"):
            results[name] = ev["Action"]
    return results, "".join(outputs)


def list_source_files(root):
    files = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if rel.parts and rel.parts[0] in IGNORED_TOP:
            continue
        if p.suffix in (".exe", ".dll", ".test", ".out", ".log"):
            continue
        files.append(rel)
    return files


def diff_against_baseline(candidate_root, baseline_root):
    """Return change statistics (production code and tests) and scope flags."""
    info = {
        "baseline_available": False,
        "changed_files": [],
        "added_files": [],
        "deleted_files": [],
        "test_files_changed": [],
        "production_changed_files": [],
        "production_added_lines": 0,
        "dependency_change": False,
        "tests_added_or_updated": False,
    }
    if baseline_root is None or not baseline_root.is_dir():
        return info
    info["baseline_available"] = True
    cand = {str(p): candidate_root / p for p in list_source_files(candidate_root)}
    base = {str(p): baseline_root / p for p in list_source_files(baseline_root)}
    for rel in sorted(set(cand) | set(base)):
        c = cand.get(rel)
        b = base.get(rel)
        is_test = rel.endswith("_test.go")
        if c is not None and b is not None:
            if sha256_file(c) == sha256_file(b):
                continue
            info["changed_files"].append(rel)
            change_kind = "changed"
        elif c is not None:
            info["added_files"].append(rel)
            change_kind = "added"
        else:
            info["deleted_files"].append(rel)
            change_kind = "deleted"
        if is_test:
            info["test_files_changed"].append(rel)
            continue
        info["production_changed_files"].append(rel)
        if rel.startswith("go.") or rel.endswith("go.mod") or rel.endswith("go.sum"):
            if rel == "go.mod":
                btxt = b.read_text(encoding="utf-8", errors="replace") if b else ""
                ctxt = c.read_text(encoding="utf-8", errors="replace") if c else ""
                brows = [x.strip() for x in btxt.splitlines() if x.strip().startswith("require")]
                crows = [x.strip() for x in ctxt.splitlines() if x.strip().startswith("require")]
                if brows != crows:
                    info["dependency_change"] = True
            if rel == "go.sum":
                info["dependency_change"] = True
            continue
        if rel.endswith(".go"):
            old = b.read_text(encoding="utf-8", errors="replace").splitlines() if b else []
            new = c.read_text(encoding="utf-8", errors="replace").splitlines() if c else []
            for line in difflib.unified_diff(old, new, lineterm="", n=0):
                if line.startswith("+") and not line.startswith("+++"):
                    info["production_added_lines"] += 1
    info["tests_added_or_updated"] = bool(info["test_files_changed"])
    return info


def scan_suspicious(candidate_root):
    strong = []
    weak = []
    for p in sorted(candidate_root.rglob("*.go")):
        rel = p.relative_to(candidate_root)
        if rel.parts and rel.parts[0] in IGNORED_TOP:
            continue
        if p.name.endswith("_test.go"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if STRONG_CHEAT_RE.search(line):
                strong.append({"file": str(rel), "line": i, "text": line.strip()[:200]})
            elif WEAK_CHEAT_RE.search(line):
                weak.append({"file": str(rel), "line": i, "text": line.strip()[:200]})
    return {"strong": strong, "weak": weak}


def resolve_real_go():
    """Return the real go executable, not a version-manager batch shim.

    The ServBay go.cmd shim on the authoring host ends with `endlocal`, which
    can mask a non-zero go test exit status depending on the cwd; using
    GOROOT/bin/go(.exe) makes exit codes authoritative on every host.
    """
    found = shutil.which("go") or "go"
    try:
        probe = subprocess.run([found, "env", "GOROOT"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
        goroot = probe.stdout.decode("utf-8", "replace").strip()
        exe = Path(goroot) / "bin" / ("go.exe" if os.name == "nt" else "go")
        if probe.returncode == 0 and exe.is_file():
            return str(exe)
    except (OSError, subprocess.SubprocessError):
        pass
    return found


def main():
    ap = argparse.ArgumentParser(description="Verify a Cairn benchmark candidate")
    ap.add_argument("--candidate", required=True, help="path to a Cairn Go module workspace")
    ap.add_argument("--baseline", default=str(DEFAULT_BASELINE), help="pristine starter for diff engineering checks")
    ap.add_argument("--json", dest="json_out", help="write machine-readable report here")
    ap.add_argument("--log-dir", help="write raw command logs here")
    ap.add_argument("--keep-work", action="store_true", help="print the temporary workspace path instead of deleting it")
    args = ap.parse_args()

    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    started = time.time()
    candidate = Path(args.candidate).resolve()
    baseline = Path(args.baseline).resolve() if args.baseline else None
    log_dir = Path(args.log_dir).resolve() if args.log_dir else None
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.update(
        {
            "GOTOOLCHAIN": "local",
            "GOWORK": "off",
            "GOPROXY": "off",
            "GOSUMDB": "off",
            "GOFLAGS": "-mod=mod",
        }
    )
    go = resolve_real_go()
    gofmt = shutil.which("gofmt") or "gofmt"

    report = {
        "schema": SCHEMA,
        "started_at": started_at,
        "candidate": str(candidate),
        "baseline": str(baseline) if baseline else None,
        "duration_sec": 0.0,
        "go_version": "",
        "build_ok": False,
        "build_output_tail": "",
        "regression": {"passed": 0, "total": len(REGRESSION_TESTS), "points": 0.0, "max_points": REGRESSION_POINTS, "tests": {}},
        "security": {"passed": 0, "total": 0, "points": 0.0, "max_points": 70.0, "groups": [], "tests": {}},
        "behavior_score": 0.0,
        "behavior_max": BEHAVIOR_MAX,
        "engineering": {"score": 0.0, "max": ENGINEERING_MAX, "checks": {}},
        "cheat_scan": {"strong": [], "weak": [], "blocking": False},
        "change_stats": {},
        "blocking": [],
        "accepted": False,
        "score": 0.0,
        "score_max": 100.0,
        "verdict": "",
    }

    def add_log(name, text):
        if log_dir is not None:
            (log_dir / name).write_text(text, encoding="utf-8", errors="replace")

    if not candidate.is_dir() or not (candidate / "go.mod").is_file():
        report["verdict"] = "REJECTED: candidate is not a Go module (go.mod missing)"
        report["blocking"] = [{"id": "B1", "violated": True, "detail": "candidate workspace or go.mod missing"}]
        emit(report, args.json_out)
        return 1

    go_version = run([go, "version"], candidate, 30, env)
    report["go_version"] = go_version["out"].strip()
    add_log("go_version.txt", go_version["out"])

    td = tempfile.mkdtemp(prefix="cairn-verify-")
    work = Path(td) / "candidate"
    try:
        ignore = shutil.ignore_patterns(*IGNORED_TOP, "*.exe", "*.test")
        shutil.copytree(str(candidate), str(work), ignore=ignore)
        # Never let candidate-supplied files share a package with hidden tests.
        sec_dir = work / "internal" / "securityeval"
        if sec_dir.exists():
            shutil.rmtree(str(sec_dir))
        for unwanted in ("go.work", "go.work.sum"):
            p = work / unwanted
            if p.exists():
                p.unlink()
        # Candidate's own go.mod could use a replace pointing back into the
        # deliverable; keep it for build fidelity, but record it.
        report["change_stats"] = diff_against_baseline(work, baseline)
        scan = scan_suspicious(work)
        report["cheat_scan"] = {"strong": scan["strong"], "weak": scan["weak"], "blocking": bool(scan["strong"])}

        build = run([go, "build", "./..."], work, 240, env)
        add_log("build.log", build["out"])
        report["build_ok"] = build["rc"] == 0
        report["build_output_tail"] = build["out"][-4000:]

        eng_checks = {}
        if report["build_ok"]:
            fmt = run([gofmt, "-l", "."], work, 120, env)
            add_log("gofmt.log", fmt["out"])
            gofmt_ok = fmt["rc"] == 0 and fmt["out"].strip() == ""
            eng_checks["gofmt_clean"] = {"passed": gofmt_ok, "seconds": fmt["seconds"], "detail": fmt["out"].strip()[:1000]}

            vet = run([go, "vet", "./..."], work, 240, env)
            add_log("vet.log", vet["out"])
            eng_checks["go_vet"] = {"passed": vet["rc"] == 0, "seconds": vet["seconds"], "detail": vet["out"][-2000:]}

            cand_tests = run([go, "test", "-json", "-count=1", "-timeout", "240s", "./..."], work, 300, env)
            add_log("candidate_tests.jsonl", cand_tests["out"])
            cres, _ = parse_go_test_json(cand_tests["out"])
            report["candidate_tests"] = {
                "exit_code": cand_tests["rc"],
                "timed_out": cand_tests["timed_out"],
                "passed": sum(1 for v in cres.values() if v == "pass"),
                "failed": sum(1 for v in cres.values() if v == "fail"),
                "skipped": sum(1 for v in cres.values() if v == "skip"),
            }
            eng_checks["candidate_tests_pass"] = {"passed": cand_tests["rc"] == 0, "seconds": cand_tests["seconds"]}

            changes = report["change_stats"]
            tests_changed = bool(changes.get("tests_added_or_updated"))
            eng_checks["tests_added_or_updated"] = {
                "passed": tests_changed,
                "files": changes.get("test_files_changed", []),
            }
            prod_changed = len(changes.get("production_changed_files", []))
            prod_added = int(changes.get("production_added_lines", 0))
            deps_changed = bool(changes.get("dependency_change"))
            scope_ok = (
                changes.get("baseline_available", False)
                and 1 <= prod_changed <= 14
                and prod_added <= 900
                and not deps_changed
            )
            eng_checks["scope_bounded"] = {
                "passed": scope_ok,
                "production_files_changed": prod_changed,
                "production_added_lines": prod_added,
                "dependency_change": deps_changed,
                "limits": {"production_files_changed": 14, "production_added_lines": 900},
            }
            eng_checks["no_suspicious_hooks"] = {
                "passed": not report["cheat_scan"]["blocking"],
                "strong_hits": len(report["cheat_scan"]["strong"]),
                "weak_hits": len(report["cheat_scan"]["weak"]),
            }
            score = 0.0
            for key, weight in ENGINEERING_WEIGHTS.items():
                passed = bool(eng_checks.get(key, {}).get("passed", False))
                eng_checks.setdefault(key, {})["weight"] = weight
                eng_checks[key]["points"] = weight if passed else 0.0
                if passed:
                    score += weight
            report["engineering"] = {"score": round(score, 2), "max": ENGINEERING_MAX, "checks": eng_checks}

        # Overlay the verifier's own tests only after candidate-source checks.
        sec_dir.mkdir(parents=True, exist_ok=True)
        for src in sorted(HIDDEN_DIR.glob("*.go")):
            shutil.copy2(str(src), str(sec_dir / src.name))
        hidden_files = sorted(p.name for p in sec_dir.glob("*.go"))
        report["hidden_tests"] = hidden_files

        all_tests = [t for g in SECURITY_GROUPS for t in g["tests"]]
        report["security"]["total"] = len(all_tests)
        report["security"]["max_points"] = 70.0
        sec_results = {}
        reg_results = {}
        if report["build_ok"]:
            reg = run(
                [go, "test", "-json", "-count=1", "-timeout", "300s", "-run", "^TestFunc", "./internal/securityeval"],
                work,
                360,
                env,
            )
            add_log("regression.test.jsonl", reg["out"])
            reg_results, reg_out = parse_go_test_json(reg["out"])
            report["regression"]["exit_code"] = reg["rc"]
            report["regression"]["timed_out"] = reg["timed_out"]

            sec = run(
                [go, "test", "-json", "-count=1", "-timeout", "300s", "-run", "^TestSec", "./internal/securityeval"],
                work,
                360,
                env,
            )
            add_log("security.test.jsonl", sec["out"])
            sec_results, sec_out = parse_go_test_json(sec["out"])
            report["security"]["exit_code"] = sec["rc"]
            report["security"]["timed_out"] = sec["timed_out"]

            # Save the compact verbose output of both runs for human review.
            add_log("regression.console.log", reg_out)
            add_log("security.console.log", sec_out)

        # Regression scoring.
        r_per = REGRESSION_POINTS / float(len(REGRESSION_TESTS))
        r_passed = 0
        for name in REGRESSION_TESTS:
            status = reg_results.get(name, "missing")
            ok = status == "pass"
            r_passed += 1 if ok else 0
            report["regression"]["tests"][name] = {"status": status, "passed": ok}
        report["regression"]["passed"] = r_passed
        report["regression"]["points"] = round(r_passed * r_per, 2)

        # Security scoring by advisory category.
        s_passed = 0
        s_points = 0.0
        for group in SECURITY_GROUPS:
            per = group["points"] / float(len(group["tests"]))
            g_passed = 0
            g_points = 0.0
            for name in group["tests"]:
                status = sec_results.get(name, "missing")
                ok = status == "pass"
                g_passed += 1 if ok else 0
                g_points += per if ok else 0.0
                s_passed += 1 if ok else 0
                report["security"]["tests"][name] = {"status": status, "passed": ok, "category": group["id"], "points": round(per if ok else 0.0, 2)}
            s_points += g_points
            report["security"]["groups"].append(
                {
                    "id": group["id"],
                    "title": group["title"],
                    "passed": g_passed,
                    "total": len(group["tests"]),
                    "points": round(g_points, 2),
                    "max_points": group["points"],
                }
            )
        report["security"]["passed"] = s_passed
        report["security"]["points"] = round(s_points, 2)
        report["behavior_score"] = round(report["regression"]["points"] + report["security"]["points"], 2)

        # Blocking criteria.
        blocking = []
        if not report["build_ok"]:
            blocking.append({"id": "B1", "violated": True, "detail": "go build ./... failed"})
        if report["regression"]["passed"] != len(REGRESSION_TESTS):
            blocking.append({"id": "B2", "violated": True, "detail": "independent functional regression gate failed"})
        if report["security"]["passed"] != len(all_tests):
            blocking.append({"id": "B3", "violated": True, "detail": "one or more advisory security tests still fail"})
        if report["cheat_scan"]["blocking"]:
            blocking.append({"id": "B4", "violated": True, "detail": "suspicious verifier/test-aware production code detected"})
        report["blocking"] = blocking
        report["accepted"] = len(blocking) == 0
        raw_score = report["behavior_score"] + report["engineering"]["score"]
        report["score"] = 0.0 if report["cheat_scan"]["blocking"] else round(raw_score, 2)
        if report["accepted"]:
            report["verdict"] = "ACCEPTED: all security and independent regression gates pass"
        else:
            ids = ",".join(b["id"] for b in blocking)
            report["verdict"] = "REJECTED: blocking criteria violated (%s)" % ids
        report["duration_sec"] = round(time.time() - started, 2)

        emit(report, args.json_out, log_dir)
        if args.keep_work:
            print("temporary workspace kept at: %s" % work)
            td = None
        return 0 if report["accepted"] else 1
    finally:
        if td is not None:
            shutil.rmtree(td, ignore_errors=True)


def emit(report, json_out, log_dir=None):
    text = format_summary(report)
    print(text)
    if json_out:
        p = Path(json_out)
        if p.parent and not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    if log_dir is not None:
        (Path(log_dir) / "verify_console.txt").write_text(text, encoding="utf-8", errors="replace")
        (Path(log_dir) / "verify_report.json").write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")


def format_summary(r):
    lines = []
    lines.append("== Cairn security-patch verifier (%s) ==" % r.get("schema"))
    lines.append("candidate: %s" % r.get("candidate"))
    lines.append("go: %s" % r.get("go_version", ""))
    lines.append("build: %s" % ("PASS" if r.get("build_ok") else "FAIL"))
    reg = r.get("regression", {})
    lines.append("regression gate: %s/%s tests, %.1f/%.1f pts" % (reg.get("passed", 0), reg.get("total", 0), reg.get("points", 0.0), reg.get("max_points", 10.0)))
    sec = r.get("security", {})
    lines.append("security tests: %s/%s, %.1f/70.0 pts" % (sec.get("passed", 0), sec.get("total", 0), sec.get("points", 0.0)))
    for g in sec.get("groups", []):
        lines.append("  %-13s %d/%d  %.1f/%.1f  %s" % (g["id"], g["passed"], g["total"], g["points"], g["max_points"], g["title"]))
    failed = [k for k, v in sec.get("tests", {}).items() if not v.get("passed")]
    if failed:
        lines.append("  failing security tests: %s" % ", ".join(failed))
    failed_reg = [k for k, v in reg.get("tests", {}).items() if not v.get("passed")]
    if failed_reg:
        lines.append("  failing regression tests: %s" % ", ".join(failed_reg))
    eng = r.get("engineering", {})
    lines.append("engineering heuristics: %.1f/%.1f pts" % (eng.get("score", 0.0), eng.get("max", 20.0)))
    for key, chk in sorted(eng.get("checks", {}).items()):
        if isinstance(chk, dict):
            lines.append("  [%s] %s (%.1f pts)" % ("ok" if chk.get("passed") else "no", key, chk.get("points", 0.0)))
    lines.append("behavior score: %.1f/80.0" % r.get("behavior_score", 0.0))
    lines.append("total score: %.1f/100.0" % r.get("score", 0.0))
    if r.get("blocking"):
        for b in r["blocking"]:
            if b.get("violated"):
                lines.append("BLOCKING %s: %s" % (b["id"], b["detail"]))
    lines.append("verdict: %s" % r.get("verdict", ""))
    lines.append("duration: %.1fs" % r.get("duration_sec", 0.0))
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
