from __future__ import annotations

import json
from pathlib import Path

from tools.oracles import evaluate


def test_oracle_fixture_cases():
    path = Path(__file__).parent / "fixtures" / "oracle_cases.ndjson"
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        result = evaluate(case["oracle"], case["evidence"])
        assert result is not None, case["case_id"]
        assert result["passed"] is case["expect_passed"], (case["case_id"], result)
        if "expect_classification" in case:
            assert result["classification"] == case["expect_classification"], case["case_id"]
