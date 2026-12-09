from __future__ import annotations

from tools.hypothesis_deduplicator import Hypothesis, deduplicate


def hyp(hid, param, root=""):
    return Hypothesis(
        hyp_id=hid, vuln_type="BOLA", endpoint_id="EP-001",
        endpoint_url="https://api.example.com/v1/invoices/1",
        target_param=param, confidence="HIGH", rationale="test",
        suggested_skill="idor", impact_floor="medium", root_cause_id=root,
    )


def test_same_root_cause_is_deduplicated():
    rows = [hyp("HYP-001", "id", "authz.invoice.read"), hyp("HYP-002", "invoice", "authz.invoice.read")]
    result = deduplicate(rows, {})
    assert result[1].dedup_status == "duplicate"
    assert "Same root cause" in result[1].dedup_reason


def test_same_parameter_different_root_cause_is_not_deduplicated():
    rows = [hyp("HYP-001", "id", "authz.invoice.read"), hyp("HYP-002", "id", "authz.profile.update")]
    result = deduplicate(rows, {})
    assert all(row.dedup_status == "unique" for row in result)


def test_missing_root_cause_disables_parameter_dedup():
    rows = [hyp("HYP-001", "id"), hyp("HYP-002", "id")]
    result = deduplicate(rows, {})
    assert all(row.dedup_status == "unique" for row in result)
    assert "root cause not recorded" in result[0].dedup_reason
