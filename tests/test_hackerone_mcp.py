from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "mcp" / "hackerone_mcp.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("hackerone_mcp", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mcp = _load_module()


def _call(name: str, arguments: dict) -> dict:
    response = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    return response


def _payload(response: dict) -> dict:
    return json.loads(response["result"]["content"][0]["text"])


def test_initialize_negotiates_protocol_and_reports_server():
    response = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        }
    )
    result = response["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "hackerone"
    assert result["capabilities"]["tools"]["listChanged"] is False
    assert "untrusted" in result["instructions"]


def test_initialize_unknown_protocol_falls_back():
    response = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "1900-01-01"},
        }
    )
    assert response["result"]["protocolVersion"] == "2024-11-05"


def test_tools_list_schema_is_complete():
    response = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = {tool["name"]: tool for tool in response["result"]["tools"]}
    assert set(tools) == {
        "check_credentials",
        "list_programs",
        "get_program",
        "get_program_scope",
        "get_scope_exclusions",
        "fetch_program_bundle",
        "list_my_reports",
        "get_report",
        "search_hacktivity",
    }
    for tool in tools.values():
        assert tool["description"]
        assert tool["inputSchema"]["type"] == "object"
        assert tool["annotations"]["readOnlyHint"] is True
    assert tools["fetch_program_bundle"]["inputSchema"]["required"] == ["handle"]


def test_notifications_produce_no_response():
    assert mcp.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_ping_and_unknown_method():
    assert mcp.handle_request({"jsonrpc": "2.0", "id": 3, "method": "ping"})["result"] == {}
    response = mcp.handle_request({"jsonrpc": "2.0", "id": 4, "method": "does/not/exist"})
    assert response["error"]["code"] == -32601


def test_tools_call_get_program(monkeypatch):
    monkeypatch.setattr(
        mcp.h1,
        "get_program",
        lambda handle, **kwargs: {"program": {"handle": handle, "name": "Acme"}},
    )
    response = _call("get_program", {"handle": "acme"})
    assert response["result"]["isError"] is False
    assert _payload(response)["program"]["handle"] == "acme"


def test_tools_call_missing_argument_is_an_error_result():
    response = _call("get_program", {})
    assert response["result"]["isError"] is True
    assert "missing required argument" in _payload(response)["error"]


def test_tools_call_bad_argument_type_is_an_error_result():
    response = _call("get_program", {"handle": 123})
    assert response["result"]["isError"] is True
    assert "must be a string" in _payload(response)["error"]


def test_tools_call_clamps_integers(monkeypatch):
    seen = {}

    def fake_list_programs(page, size, **kwargs):
        seen["page"] = page
        seen["size"] = size
        return {"programs": []}

    monkeypatch.setattr(mcp.h1, "list_programs", fake_list_programs)
    assert _call("list_programs", {"page": "2", "size": "10"})["result"]["isError"] is False
    assert seen == {"page": 2, "size": 10}
    response = _call("list_programs", {"size": 101})
    assert response["result"]["isError"] is True


def test_unknown_tool_is_a_protocol_error():
    response = _call("delete_everything", {})
    assert response["error"]["code"] == -32602


def test_hackerone_error_is_returned_without_traceback(monkeypatch):
    def boom(handle, **kwargs):
        raise mcp.h1.HackerOneError("credentials missing")

    monkeypatch.setattr(mcp.h1, "get_program", boom)
    response = _call("get_program", {"handle": "acme"})
    assert response["result"]["isError"] is True
    payload = _payload(response)
    assert payload["error"] == "credentials missing"
    assert "Traceback" not in json.dumps(payload)


def test_self_test_lists_read_only_tools(capsys):
    assert mcp.main(["--self-test"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["server"]["name"] == "hackerone"
    assert "fetch_program_bundle" in payload["tools"]
