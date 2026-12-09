from __future__ import annotations

import json
from pathlib import Path

from tools.graph_store import GraphStore


def test_asset_node_edge_anchor_and_lineage(tmp_path):
    store = GraphStore(tmp_path / "graph.db")
    asset = store.upsert_asset("api.example.com", url="https://api.example.com",
                               asset_type="api", program="example", state="mapped")
    hypothesis = store.add_node("hypothesis", "HYP-001", task_id="TASK-001")
    finding = store.add_node("finding", "FIND-001", task_id="TASK-001", state="SUBMISSION_READY")
    store.add_edge(hypothesis, "yields", finding)
    store.anchor(finding, asset, "finding")

    lineage = store.lineage(finding, depth=3)
    assert lineage["node"] == finding
    assert {node["id"] for node in lineage["nodes"]} == {hypothesis, finding}
    assert any(edge["rel"] == "yields" for edge in lineage["edges"])
    assert any(item["id"] == asset for item in lineage["assets"])


def test_duplicate_asset_and_node_are_reused(tmp_path):
    store = GraphStore(tmp_path / "graph.db")
    first = store.upsert_asset("api.example.com", url="https://api.example.com")
    second = store.upsert_asset("api.example.com", url="https://api.example.com", state="spidered")
    assert first == second
    node_a = store.add_node("fact", "server is nginx", task_id="TASK-001")
    node_b = store.add_node("fact", "server is nginx", task_id="TASK-001")
    assert node_a == node_b


def test_ingest_findings_creates_asset_and_hypothesis_edge(tmp_path):
    store = GraphStore(tmp_path / "graph.db")
    findings = tmp_path / "findings"
    findings.mkdir()
    data = json.loads(Path("tests/fixtures/bola_confirmed/finding.json").read_text())
    (findings / "FIND-001.json").write_text(json.dumps(data))
    result = store.ingest_findings(findings)
    assert result["findings"] == 1
    assert result["assets"] == 1
    assert result["nodes"] == 2
    assert result["edges"] == 1
    assert result["anchors"] == 1
    assert result["nodes_by_kind"]["finding"] == 1
    assert result["nodes_by_kind"]["hypothesis"] == 1


def test_untested_assets(tmp_path):
    store = GraphStore(tmp_path / "graph.db")
    tested = store.upsert_asset("tested.example.com", program="example")
    untested = store.upsert_asset("untested.example.com", program="example")
    node = store.add_node("coverage", "https://tested.example.com::idor", state="no_issue_found")
    store.anchor(node, tested, "coverage")
    rows = store.untested("example")
    assert [row["id"] for row in rows] == [untested]


def test_ingest_coverage_anchors_entries(tmp_path):
    store = GraphStore(tmp_path / "graph.db")
    coverage = tmp_path / "coverage.json"
    coverage.write_text(json.dumps({
        "program": "example",
        "assets": [{"id": "A1", "asset": "api.example.com", "type": "URL", "state": "mapped"}],
        "entries": [{
            "asset_id": "A1", "surface": "https://api.example.com/items",
            "risk_area": "idor", "outcome": "no_issue_found", "evidence": "RESULT-001",
        }],
    }))
    result = store.ingest_coverage(coverage)
    assert result["coverage_entries"] == 1
    assert result["anchors"] == 1


def test_stats_and_missing_inputs(tmp_path):
    store = GraphStore(tmp_path / "graph.db")
    assert store.stats()["assets"] == 0
    try:
        store.ingest_coverage(tmp_path / "missing.json")
    except ValueError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("expected ValueError")
