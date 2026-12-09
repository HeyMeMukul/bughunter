#!/usr/bin/env python3
"""Oracle registry."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.auth_bypass import AuthBypassOracle
from tools.oracles.bola import BolaOracle
from tools.oracles.csrf import CsrfOracle
from tools.oracles.file_access import FileAccessOracle
from tools.oracles.race_condition import RaceConditionOracle
from tools.oracles.sqli import SqliOracle
from tools.oracles.ssrf import SsrfOracle
from tools.oracles.xss import XssOracle

ORACLES = [
    BolaOracle(), XssOracle(), SsrfOracle(), SqliOracle(), CsrfOracle(),
    AuthBypassOracle(), RaceConditionOracle(), FileAccessOracle(),
]

BY_NAME = {}
for oracle in ORACLES:
    BY_NAME[oracle.name] = oracle
    for alias in oracle.aliases:
        BY_NAME[alias] = oracle


def get_oracle(name: str):
    if not name:
        return None
    return BY_NAME.get(str(name).strip().lower())


def evaluate(name: str, evidence: dict) -> dict | None:
    oracle = get_oracle(name)
    if oracle is None:
        return None
    return oracle.evaluate(evidence).to_dict()


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run a vulnerability proof oracle on evidence JSON")
    parser.add_argument("oracle", help="oracle name or alias")
    parser.add_argument("evidence", help="JSON evidence file")
    args = parser.parse_args(argv)
    evidence = json.loads(open(args.evidence).read())
    result = evaluate(args.oracle, evidence)
    if result is None:
        print(json.dumps({"passed": False, "reason": "UNSUPPORTED_PROOF_CLASS"}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
