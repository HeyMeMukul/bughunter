from __future__ import annotations

from tools.response_diff import ResponseDiffer


def _response(status, body):
    return f"HTTP/1.1 {status} OK\nContent-Type: text/plain\nContent-Length: {len(body)}\n\n{body}"


def test_comparison_is_anomaly_only():
    differ = ResponseDiffer()
    result = differ.compare_responses(_response(403, "denied"), _response(404, "missing"), _response(200, "secret-data"))
    assert result["security_property_proven"] is False
    assert result["verdict"] in {"ANOMALY", "NO_ANOMALY"}
    assert result["verdict"] != "CONFIRMED"
    assert result["classification"] == "ANOMALY"


def test_no_change_is_not_confirmed():
    differ = ResponseDiffer()
    result = differ.compare_responses(_response(200, "a"), _response(200, "b"), _response(200, "a"))
    assert result["security_property_proven"] is False
    assert "CONFIRMED" not in result["verdict"]
