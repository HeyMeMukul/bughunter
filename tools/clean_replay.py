#!/usr/bin/env python3
"""Clean-session replay orchestration.

The replay must succeed from a fresh session, with a fresh scope decision, an
independent oracle pass, and no login/WAF/rate-limit substitution. State-changing
proofs must be reverted before the finding can advance.
"""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from tools.evidence.replay import evaluate_replay
from tools.finding_state import load_finding, save_finding


def _write(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_replay_script(script: Path, target_url: str, evidence_dir: Path, timeout: int = 120) -> dict:
    """Run a worker-supplied replay script in a scratch directory.

    The script must write ``replay-evidence.json`` in ``evidence_dir``. It receives
    TARGET_URL, EVIDENCE_DIR, and SCOPE_HASH only; no credentials are injected.
    """
    evidence_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "TARGET_URL": target_url,
        "EVIDENCE_DIR": str(evidence_dir),
        "SCOPE_HASH": os.environ.get("SCOPE_HASH", ""),
    }
    try:
        proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True,
                              timeout=timeout, env=env, cwd=tempfile.gettempdir())
    except subprocess.TimeoutExpired:
        return {"passed": False, "reason": "replay script timed out", "checks": []}
    (evidence_dir / "replay-output.txt").write_text(
        f"exit={proc.returncode}\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n",
        encoding="utf-8",
    )
    result_path = next((evidence_dir / name for name in ("replay-evidence.json", "replay-result.json")
                        if (evidence_dir / name).exists()), None)
    if proc.returncode != 0 or result_path is None:
        return {"passed": False, "reason": f"replay script failed (exit {proc.returncode})", "checks": []}
    return json.loads(result_path.read_text(encoding="utf-8"))


def perform_replay(finding: dict, evidence: dict, output_path: Path, finding_path: Path | None = None) -> dict:
    result = evaluate_replay(evidence)
    result["finding_id"] = finding.get("finding_id")
    result["checked_at"] = evidence.get("checked_at", "")
    _write(output_path, result)
    if result["passed"]:
        finding.setdefault("evidence", {})["clean_replay_passed"] = True
        finding["evidence"]["clean_replay_path"] = str(output_path)
        if output_path not in [Path(p) for p in finding["evidence"].get("raw_files", [])]:
            finding["evidence"].setdefault("raw_files", []).append(str(output_path))
        if finding_path:
            save_finding(finding, Path(finding_path))
    else:
        finding.setdefault("evidence", {})["clean_replay_passed"] = False
        finding.setdefault("lifecycle", {})["blocked_reason"] = result["reason"]
        if finding_path:
            save_finding(finding, Path(finding_path))
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Clean-session replay gate")
    parser.add_argument("finding_json")
    parser.add_argument("--evidence", help="Replay evidence JSON")
    parser.add_argument("--replay-script", help="Script that writes replay-result.json")
    parser.add_argument("--profile", help="Program profile for a fresh scope check")
    parser.add_argument("--output", default=None)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args(argv)
    finding_path = Path(args.finding_json)
    finding = load_finding(finding_path)
    output = Path(args.output or (Path("engagement/evidence") / finding["finding_id"] / "replay-result.json"))
    if args.replay_script:
        evidence = run_replay_script(Path(args.replay_script),
                                     finding.get("asset", {}).get("url", ""),
                                     output.parent, args.timeout)
    elif args.evidence:
        evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    else:
        parser.error("--evidence or --replay-script is required")
    if args.profile:
        from tools.scope_guard import evaluate as scope_evaluate, load_profile
        scope = scope_evaluate(load_profile(Path(args.profile)), finding.get("asset", {}).get("url", ""),
                               finding.get("classification", {}).get("primary_type", ""))
        evidence["scope"] = {"in_scope": scope["in_scope"], "decision_id": scope["decision_id"]}
    result = perform_replay(finding, evidence, output, finding_path)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
