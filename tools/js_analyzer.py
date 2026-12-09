#!/usr/bin/env python3
"""JavaScript / HTML endpoint, parameter, and secret extraction (jsluice- and LinkFinder-inspired).

Reads local spider artifacts (or one scope-checked URL), then produces:

* ``endpoints.txt`` — deduplicated API paths and URLs
* ``params.txt`` / ``params_priority.txt`` — target-specific parameter wordlists
* ``secrets_masked.json`` — provider type, masked value, hash, source line
* ``js_analysis.json`` — full machine-readable result
* ``summary.md`` — short human summary

Raw secrets are never written unless ``--write-raw-secrets`` is passed; that file
is mode 0600 and must remain in the ignored engagement directory.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import security_patterns as sp  # noqa: E402
import net_policy  # noqa: E402

try:  # scope checks are only needed for URL mode
    import scope_guard
except Exception:  # pragma: no cover - yaml is an optional install
    scope_guard = None

SCAN_EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".html", ".htm", ".json", ".map",
}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".cache", "vendor"}
STATIC_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "css", "woff", "woff2",
    "ttf", "otf", "eot", "mp4", "webm", "mp3", "wav", "pdf", "zip", "gz", "tar",
    "map", "js", "mjs", "cjs", "ts", "tsx", "exe", "dmg", "apk", "ipa", "bin", "dat",
}
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_LINE_CHARS = 10000
JSLUICE_TIMEOUT_SECONDS = 120
JSLUICE_BATCH_SIZE = 100
JSLUICE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"}
USER_AGENT = "bugbounty-framework-js-analyzer/1.0"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler)

QUOTED_ENDPOINT = re.compile(r"""["'`]((?:(?:https?:)?//|/)[^"'`\s<>]{1,1500})["'`]""")
BARE_URL = re.compile(r"""(?<!["'`])\bhttps?://[^\s"'`<>)]+""")
QUERY_PARAM = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,60})=")
FORM_NAME = re.compile(r"""(?i)\bname\s*=\s*["']([^"']{1,80})["']""")
SEARCH_PARAMS = re.compile(r"""(?:set|append|get)\(\s*["']([A-Za-z_][A-Za-z0-9_.-]{1,60})["']""")
OBJECT_BLOCK = re.compile(
    r"""(?is)(?:params|data|body|query|filter|payload|form)\s*[:=]\s*\{([^{}]{0,1200})\}"""
)
CALL_OBJECT = re.compile(
    r"""(?is)(?:axios\.\w+|fetch|request|\$\.ajax)\s*\([^;{{}]{0,500}?\{([^{}]{0,1200})\}"""
)
OBJECT_KEY = re.compile(r"""(?:"([A-Za-z_][A-Za-z0-9_.-]{1,50})"|'([A-Za-z_][A-Za-z0-9_.-]{1,50})'|([A-Za-z_][A-Za-z0-9_-]{1,50}))\s*:""")
HIGH_ENTROPY_ASSIGNMENT = re.compile(
    r"""(?i)(?:^|[^\w])([A-Za-z_][A-Za-z0-9_]*(?:key|secret|token|pass|auth)[A-Za-z0-9_]*)\s*[:=]\s*["']([^"'\r\n]{20,200})["']"""
)
# Only simple ``${...}`` expressions without nested braces; bounded to avoid blowups.
TEMPLATE_EXPRESSION = re.compile(r"\$\{[^{}]{0,500}\}")

PARAM_DENYLIST = {
    "accept", "accept-encoding", "access-control-allow-origin", "action", "align", "allow",
    "alt", "aria", "async", "autocomplete", "autofocus", "autoplay", "background", "border",
    "cellpadding", "cellspacing", "charset", "checked", "class", "className", "colspan",
    "content", "content-type", "controls", "crossorigin", "data", "defer", "dir", "disabled",
    "display", "download", "draggable", "enctype", "for", "form", "frame", "height", "hidden",
    "href", "hreflang", "http-equiv", "id", "integrity", "label", "lang", "loading", "loop",
    "max", "maxlength", "media", "method", "min", "minlength", "multiple", "muted", "name",
    "novalidate", "onclick", "onerror", "onload", "placeholder", "poster", "preload", "readonly",
    "rel", "required", "role", "rowspan", "scope", "selected", "shape", "size", "sizes", "slot",
    "span", "spellcheck", "src", "srcset", "step", "style", "tabindex", "target", "title",
    "translate", "type", "usemap", "value", "width", "wrap", "xmlns",
    "then", "catch", "finally", "function", "return", "const", "let", "var", "true", "false",
    "null", "undefined", "new", "this", "default", "import", "export", "from", "async", "await",
    "length", "push", "pop", "slice", "splice", "concat", "join", "split", "replace", "match",
    "status", "message", "error", "success", "result", "items", "total", "count", "next", "previous",
    "headers", "body", "mode", "credentials", "cache", "redirect", "referrer", "signal", "keepalive",
}
SENSITIVE_QUERY = re.compile(
    r"(?i)([?&](?:access_token|auth|authorization|code|key|password|passwd|secret|session|sig|signature|token)=)[^&\s\"'<>]+"
)
INTERESTING_PARAMS = {
    "id", "uid", "user", "user_id", "userid", "account", "account_id", "accountid", "org",
    "org_id", "orgid", "tenant", "tenant_id", "role", "roles", "admin", "is_admin", "email",
    "username", "token", "access_token", "refresh_token", "key", "api_key", "secret", "password",
    "url", "uri", "redirect", "redirect_uri", "next", "return", "return_url", "callback",
    "file", "filename", "path", "dir", "folder", "name", "query", "search", "q", "page", "limit",
    "offset", "sort", "order", "filter", "debug", "test", "internal", "price", "amount", "coupon",
    "invoice", "payment", "mfa", "otp", "reset", "invite", "share", "export", "download", "upload",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except (ValueError, OSError):
        return str(path)


def _skip_dir(path: Path, excludes: set[str] | None = None) -> bool:
    blocked = SKIP_DIRS | (excludes or set())
    return any(part in blocked for part in path.parts)


def _iter_files(root: Path, include_globs: list[str], exclude_dirs: set[str] | None = None) -> list[Path]:
    if root.is_file():
        return [root]
    files = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or _skip_dir(path.relative_to(root), exclude_dirs):
            continue
        if path.suffix.lower() in SCAN_EXTENSIONS or any(
            fnmatch(path.name, pattern) for pattern in include_globs
        ):
            files.append(path)
    return files


def _read_text(path: Path, max_bytes: int) -> tuple[str | None, str | None]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return None, f"stat failed: {exc}"
    if size > max_bytes:
        return None, f"skipped {path.name}: {size} bytes exceeds {max_bytes}"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"read failed: {exc}"
    if b"\x00" in raw[:4096]:
        return None, f"skipped {path.name}: binary content"
    return raw.decode("utf-8", errors="replace"), None


def _join_concatenated(line: str) -> str:
    """Join adjacent string literals across a simple `+ expr +` concatenation."""
    literals = list(re.finditer(r"""(["'`])(.*?)\1""", line))
    if len(literals) < 2:
        return line
    parts = [literals[0].group(2)]
    joined = False
    for previous, current in zip(literals, literals[1:]):
        between = line[previous.end():current.start()]
        if "+" not in between or ";" in between or len(between) > 300:
            return line
        parts.append("EXPR")
        parts.append(current.group(2))
        joined = True
    return "".join(parts) if joined else line


def _replace_template_expressions(line: str) -> str:
    """Replace simple template-literal expressions (``${expr}``) with ``EXPR``.

    Only expressions inside backtick literals and without nested braces are
    replaced; anything more complex is left untouched rather than expanding the
    regex work. Backslash-escaped characters are skipped.
    """
    output: list[str] = []
    cursor = 0
    length = len(line)
    while cursor < length:
        start = line.find("`", cursor)
        if start < 0:
            output.append(line[cursor:])
            break
        output.append(line[cursor:start + 1])
        end = start + 1
        while end < length:
            character = line[end]
            if character == "\\":
                end += 2
                continue
            if character == "`":
                break
            end += 1
        segment = line[start + 1:end]
        for _ in range(2):  # tolerate one level of nested simple expressions
            replaced = TEMPLATE_EXPRESSION.sub("EXPR", segment)
            if replaced == segment:
                break
            segment = replaced
        output.append(segment)
        if end < length:
            output.append("`")
            end += 1
        cursor = end
    return "".join(output)


def _cap_line(line: str, max_chars: int) -> tuple[str, bool]:
    """Bound one line before running any regular expression over it."""
    if max_chars <= 0 or len(line) <= max_chars:
        return line, False
    return line[:max_chars], True


def _endpoint_method(line: str) -> str:
    lowered = line.lower()
    if any(token in lowered for token in ("axios.post", "method: 'post'", 'method: "post"', "method:'post'")):
        return "POST"
    if any(token in lowered for token in ("axios.put", "method: 'put'", 'method: "put"', "method:'put'")):
        return "PUT"
    if any(token in lowered for token in ("axios.patch", "method: 'patch'", 'method: "patch"', "method:'patch'")):
        return "PATCH"
    if any(token in lowered for token in ("axios.delete", "method: 'delete'", 'method: "delete"', "method:'delete'")):
        return "DELETE"
    return "GET"


def _normalize_endpoint(raw: str) -> str | None:
    value = raw.strip().strip("'\"").rstrip("),;]}")
    if not value or len(value) < 2 or len(value) > 2000:
        return None
    lowered = value.lower()
    if lowered.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:", "#", "{{", "}}")) or " " in value:
        return None
    if value in {"//", "/"}:
        return None
    path = urllib.parse.urlsplit(value).path
    extension = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if extension in STATIC_EXTENSIONS:
        return None
    if not value.startswith(("http://", "https://", "//", "/")):
        return None
    return value


def _redact_query(text: str) -> str:
    return SENSITIVE_QUERY.sub(r"\1REDACTED", text)


def _absolutize(value: str, base_url: str | None) -> str:
    if not base_url:
        return value
    if value.startswith("//"):
        scheme = urllib.parse.urlsplit(base_url).scheme or "https"
        return f"{scheme}:{value}"
    if value.startswith("/"):
        return urllib.parse.urljoin(base_url, value)
    return value


def _add_param(store: dict[str, dict], name: str, source: str, from_query: bool = False) -> None:
    name = (name or "").strip()
    if not 2 <= len(name) <= 50:
        return
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", name):
        return
    if not from_query and name.lower() in PARAM_DENYLIST:
        return
    if not from_query and name.lower().startswith(("on", "aria-", "data-")):
        return
    entry = store.setdefault(name, {"name": name, "sources": [], "score": 1})
    if source not in entry["sources"]:
        entry["sources"].append(source)
    score = 1
    if name.lower() in INTERESTING_PARAMS:
        score += 8
    if any(token in name.lower() for token in ("id", "token", "key", "secret", "url", "file", "role", "admin", "account", "tenant")):
        score += 3
    if len(name) <= 20:
        score += 1
    entry["score"] = max(entry["score"], score)


def scan_text(
    text: str,
    source: str,
    base_url: str | None = None,
    include_raw: bool = False,
    max_line_chars: int = MAX_LINE_CHARS,
) -> dict:
    endpoints: dict[tuple[str, str], dict] = {}
    params: dict[str, dict] = {}
    secrets: dict[str, dict] = {}
    truncated_lines = 0

    for line_number, line in enumerate(text.splitlines(), 1):
        line, truncated = _cap_line(line, max_line_chars)
        if truncated:
            truncated_lines += 1
        candidate_line = _join_concatenated(_replace_template_expressions(line))
        method = _endpoint_method(line)
        raw_values = []
        for match in QUOTED_ENDPOINT.finditer(candidate_line):
            raw_values.append((match.group(1), match.start(1)))
        for match in BARE_URL.finditer(candidate_line):
            raw_values.append((match.group(0), match.start(0)))
        if candidate_line != line:
            for match in re.finditer(r"""(?<![\w"'`])((?:(?:https?:)?//|/)[A-Za-z0-9_?&=./{}:%+~-]+)""", candidate_line):
                raw_values.append((match.group(1), match.start(1)))
        for raw, offset in raw_values:
            value = _normalize_endpoint(raw)
            if not value:
                continue
            absolute = _redact_query(_absolutize(value, base_url))
            key = (method, absolute)
            if key not in endpoints:
                endpoints[key] = {
                    "url": absolute,
                    "path": urllib.parse.urlsplit(absolute).path or absolute,
                    "method": method,
                    "source": source,
                    "line": line_number,
                    "context": _redact_query(line.strip())[:240],
                }
            for param_match in QUERY_PARAM.finditer(raw):
                _add_param(params, param_match.group(1), source, from_query=True)

        for match in FORM_NAME.finditer(line):
            _add_param(params, match.group(1), source)
        for match in SEARCH_PARAMS.finditer(line):
            _add_param(params, match.group(1), source)
        for match in OBJECT_BLOCK.finditer(candidate_line):
            for key_match in OBJECT_KEY.finditer(match.group(1)):
                name = key_match.group(1) or key_match.group(2) or key_match.group(3)
                _add_param(params, name, source)
        for match in CALL_OBJECT.finditer(candidate_line):
            for key_match in OBJECT_KEY.finditer(match.group(1)):
                name = key_match.group(1) or key_match.group(2) or key_match.group(3)
                _add_param(params, name, source)

        line_findings: list[tuple[str, str, str, str, str]] = []
        seen_on_line = set()
        for pattern in sp.PATTERNS:
            for match in pattern.regex.finditer(line):
                secret = match.group("value") if "value" in match.re.groupindex else match.group(0)
                if not secret:
                    continue
                secret_hash = sp.digest(secret)
                if secret_hash in secrets or secret_hash in seen_on_line:
                    continue
                seen_on_line.add(secret_hash)
                line_findings.append(
                    (pattern.name, pattern.provider, pattern.confidence, secret, secret_hash)
                )
        for match in HIGH_ENTROPY_ASSIGNMENT.finditer(line):
            value = match.group(2)
            if sp.detect(value) or not sp.looks_like_secret(value):
                continue
            secret_hash = sp.digest(value)
            if secret_hash in secrets or secret_hash in seen_on_line:
                continue
            seen_on_line.add(secret_hash)
            line_findings.append(
                ("high_entropy_assignment", "manual", "low", value, secret_hash)
            )
        context_line = line
        for _, _, _, raw_value, _ in sorted(line_findings, key=lambda item: len(item[3]), reverse=True):
            context_line = context_line.replace(raw_value, "[REDACTED]")
        context_line = re.sub(r"\s+", " ", _redact_query(context_line)).strip()[:240]
        for finding_type, provider, confidence, secret, secret_hash in line_findings:
            entry = {
                "type": finding_type,
                "provider": provider,
                "confidence": confidence,
                "masked": sp.mask(secret),
                "sha256": secret_hash,
                "length": len(secret),
                "source": source,
                "line": line_number,
                "context": context_line,
            }
            if include_raw:
                entry["raw"] = secret
            secrets[secret_hash] = entry

    return {
        "endpoints": list(endpoints.values()),
        "params": list(params.values()),
        "secrets": list(secrets.values()),
        "truncated_lines": truncated_lines,
    }


def _scan_source_map(
    path: Path,
    text: str,
    base_url: str | None,
    results: dict,
    include_raw: bool = False,
    max_line_chars: int = MAX_LINE_CHARS,
) -> tuple[int, int]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return 0, 0
    sources = payload.get("sources") if isinstance(payload, dict) else None
    contents = payload.get("sourcesContent") if isinstance(payload, dict) else None
    if not isinstance(sources, list) or not isinstance(contents, list):
        return 0, 0
    scanned = 0
    truncated_lines = 0
    for name, content in zip(sources, contents):
        if not isinstance(content, str):
            continue
        source = f"{_relative(path)}!{name}"
        found = scan_text(
            content, source, base_url, include_raw=include_raw, max_line_chars=max_line_chars
        )
        results["endpoints"].extend(found["endpoints"])
        results["params"].extend(found["params"])
        results["secrets"].extend(found["secrets"])
        truncated_lines += found.get("truncated_lines", 0)
        scanned += 1
        if scanned >= 200:
            break
    return scanned, truncated_lines


def _jsluice_command(binary: str, command: str, paths: list[Path], timeout: float) -> tuple[list[dict], str | None]:
    try:
        completed = subprocess.run(
            [binary, command, *[str(path) for path in paths]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return [], f"jsluice {command} failed: {exc}"
    if completed.returncode != 0:
        detail = (completed.stderr or "").strip().splitlines()
        return [], f"jsluice {command} exited {completed.returncode}: {(detail[-1] if detail else '')[:200]}"
    items = []
    for line in completed.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            items.append(item)
    return items, None


def _run_jsluice(
    paths: list[Path],
    base_url: str | None,
    include_raw: bool = False,
    timeout: float = JSLUICE_TIMEOUT_SECONDS,
) -> dict | None:
    """Run the optional ``jsluice`` binary over local files, bounded and read-only.

    Returns ``None`` when the binary is not installed. Output is merged into the
    built-in analyzer result; jsluice secrets are masked exactly like built-ins.
    """
    binary = shutil.which("jsluice")
    if not binary:
        return None
    targets = [path for path in paths if path.suffix.lower() in JSLUICE_EXTENSIONS]
    if not targets:
        return {
            "endpoints": [],
            "secrets": [],
            "warnings": ["--use-jsluice found no JavaScript files to scan"],
        }
    endpoints: list[dict] = []
    secrets: list[dict] = []
    warnings: list[str] = []
    seen_secrets: set[str] = set()
    for start in range(0, len(targets), JSLUICE_BATCH_SIZE):
        chunk = targets[start:start + JSLUICE_BATCH_SIZE]
        items, error = _jsluice_command(binary, "urls", chunk, timeout)
        if error:
            warnings.append(error)
        for item in items:
            raw = item.get("url") or item.get("data")
            if not isinstance(raw, str):
                continue
            value = _normalize_endpoint(raw)
            if not value:
                continue
            method = str(item.get("method") or "GET").upper()[:8]
            filename = str(item.get("filename") or item.get("source") or "jsluice")
            endpoints.append({
                "url": _redact_query(_absolutize(value, base_url)),
                "path": urllib.parse.urlsplit(value).path or value,
                "method": method,
                "source": f"{filename}:jsluice",
                "line": 0,
                "context": "",
            })
        items, error = _jsluice_command(binary, "secrets", chunk, timeout)
        if error:
            warnings.append(error)
        for item in items:
            data = item.get("data") if isinstance(item.get("data"), dict) else item
            secret = (
                data.get("value")
                or data.get("match")
                or data.get("secret")
                or item.get("secret")
            )
            if not isinstance(secret, str) or not secret or secret in seen_secrets:
                continue
            seen_secrets.add(secret)
            filename = str(item.get("filename") or item.get("source") or "jsluice")
            kind = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(item.get("kind") or "finding"))[:40]
            found = sp.detect(secret)
            secret_hash = sp.digest(secret)
            entry = {
                "type": f"jsluice_{kind}",
                "provider": found[0].provider if found else "manual",
                "confidence": "low",
                "masked": sp.mask(secret),
                "sha256": secret_hash,
                "length": len(secret),
                "source": f"{filename}:jsluice",
                "line": int(item.get("line") or 0),
                "context": "",
            }
            if include_raw:
                entry["raw"] = secret
            secrets.append(entry)
    return {"endpoints": endpoints, "secrets": secrets, "warnings": warnings}


def _dedupe(results: dict) -> None:
    endpoint_map = {}
    for item in results["endpoints"]:
        endpoint_map.setdefault((item["method"], item["url"]), item)
    results["endpoints"] = list(endpoint_map.values())

    param_map = {}
    for item in results["params"]:
        current = param_map.setdefault(item["name"], {"name": item["name"], "sources": [], "score": 1})
        for source in item.get("sources", []):
            if source not in current["sources"]:
                current["sources"].append(source)
        current["score"] = max(current["score"], item.get("score", 1))
    results["params"] = sorted(param_map.values(), key=lambda item: (-item["score"], item["name"].lower()))

    secret_map = {}
    for item in results["secrets"]:
        secret_map.setdefault(item["sha256"], item)
    results["secrets"] = sorted(secret_map.values(), key=lambda item: (item["source"], item["line"]))


def _fetch(url: str, profile_path: str | None, timeout: float, max_bytes: int,
           governor: "net_policy.Governor | None" = None) -> str:
    if scope_guard is None:
        raise SystemExit("PyYAML is required for --url scope checks")
    if not profile_path:
        raise SystemExit("--url requires --profile so scope is machine-checked")
    profile = scope_guard.load_profile(Path(profile_path))
    decision = scope_guard.evaluate(profile, url)
    if not decision["in_scope"]:
        raise SystemExit(
            "scope_guard denied: " + "; ".join(decision["reasons"]) + f" (decision {decision['decision_id']})"
        )
    try:
        if governor is not None:
            response = governor.request("GET", url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"}, timeout=timeout)
            if response.status >= 300:
                raise SystemExit(f"fetch failed: HTTP {response.status}")
            raw = response.body
        else:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
            with _OPENER.open(request, timeout=timeout) as response:
                raw = response.read(max_bytes + 1)
    except net_policy.RequestCapExceeded as exc:
        raise SystemExit(f"request cap reached: {exc}") from None
    except net_policy.BlockedByStop as exc:
        raise SystemExit(f"stopped: {exc}") from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise SystemExit(f"fetch failed: {exc}") from None
    if len(raw) > max_bytes:
        raise SystemExit(f"response exceeds {max_bytes} bytes")
    return raw.decode("utf-8", errors="replace")


def _write_outputs(results: dict, meta: dict, output_dir: Path, write_raw: bool) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    counts = {
        "endpoints": len(results["endpoints"]),
        "params": len(results["params"]),
        "secrets": len(results["secrets"]),
        "priority_params": sum(1 for item in results["params"] if item["score"] >= 8),
    }
    safe_secrets = [{key: value for key, value in item.items() if key != "raw"} for item in results["secrets"]]
    payload = {
        "meta": {**meta, "completed_at": _utc_now()},
        "counts": counts,
        "endpoints": results["endpoints"],
        "params": results["params"],
        "secrets": safe_secrets,
    }
    (output_dir / "js_analysis.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output_dir / "endpoints.txt").write_text(
        "\n".join(sorted({item["url"] for item in results["endpoints"]})) + "\n", encoding="utf-8"
    )
    (output_dir / "params.txt").write_text(
        "\n".join(sorted({item["name"] for item in results["params"]})) + "\n", encoding="utf-8"
    )
    (output_dir / "params_priority.txt").write_text(
        "\n".join(item["name"] for item in results["params"] if item["score"] >= 8) + "\n", encoding="utf-8"
    )
    (output_dir / "secrets_masked.json").write_text(
        json.dumps(safe_secrets, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if write_raw and results["secrets"]:
        raw_path = output_dir / "secrets.local.jsonl"
        with raw_path.open("w", encoding="utf-8") as handle:
            for item in results["secrets"]:
                if "raw" not in item:
                    continue
                handle.write(json.dumps({
                    "provider": item["provider"],
                    "type": item["type"],
                    "secret": item["raw"],
                    "source": item["source"],
                    "line": item["line"],
                }) + "\n")
        os.chmod(raw_path, 0o600)
    summary = [
        f"# JavaScript Analysis — {meta.get('input', '')}",
        "",
        f"- Endpoints: {counts['endpoints']}",
        f"- Parameters: {counts['params']} ({counts['priority_params']} high-signal)",
        f"- Secrets (masked): {counts['secrets']}",
        "",
        "## High-signal parameters",
        "",
        *[f"- `{item['name']}` (score {item['score']})" for item in results["params"][:25]],
        "",
        "## Notes",
        "",
        "- All values are extracted from untrusted JavaScript/HTML; verify before relying on them.",
        "- Secrets are masked. Raw values are only written with `--write-raw-secrets` (0600).",
    ]
    (output_dir / "summary.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="file or directory of spider artifacts")
    source.add_argument("--url", help="one JavaScript/HTML URL (requires --profile)")
    parser.add_argument("--profile", help="scope-guard program profile for --url")
    parser.add_argument("--rate-profile", choices=["off", "quiet", "balanced", "aggressive"],
                        help="Per-host pacing profile for --url (default: env RATE_PROFILE or off)")
    parser.add_argument("--request-cap", type=int, help="Maximum requests for --url mode")
    parser.add_argument("--task-id", default="", help="Task id for the request ledger")
    parser.add_argument("--base-url", help="resolve relative endpoints against this URL")
    parser.add_argument("--output-dir", default="engagement/recon/js")
    parser.add_argument("--include-glob", action="append", default=[], help="extra filename glob (repeatable)")
    parser.add_argument("--exclude-dir", action="append", default=[], help="directory name to skip (repeatable)")
    parser.add_argument("--max-file-bytes", type=int, default=5 * 1024 * 1024)
    parser.add_argument("--max-files", type=int, default=2000)
    parser.add_argument("--max-total-bytes", type=int, default=50 * 1024 * 1024)
    parser.add_argument(
        "--max-line-chars", type=int, default=MAX_LINE_CHARS,
        help=f"per-line analysis cap (default {MAX_LINE_CHARS}; 200-200000)",
    )
    parser.add_argument(
        "--use-jsluice", action="store_true",
        help="merge jsluice urls/secrets output when the binary is installed (local files only)",
    )
    parser.add_argument("--write-raw-secrets", action="store_true", help="write 0600 secrets.local.jsonl")
    parser.add_argument("--allow-raw-secrets", action="store_true", help="required with --write-raw-secrets")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.write_raw_secrets and not args.allow_raw_secrets:
        print("error: --write-raw-secrets requires --allow-raw-secrets", file=sys.stderr)
        return 2
    if not 200 <= args.max_line_chars <= 200000:
        print("error: --max-line-chars must be 200-200000", file=sys.stderr)
        return 2

    results = {"endpoints": [], "params": [], "secrets": []}
    warnings: list[str] = []
    source_maps = 0
    files_scanned = 0
    truncated_lines = 0
    total_bytes = 0
    jsluice_used = False
    scanned_paths: list[Path] = []
    meta = {"tool": "js_analyzer.py", "version": "1.0.1", "input": args.input or args.url}
    governor = None
    if args.url:
        governor = net_policy.Governor(
            net_policy.resolve_profile(args.rate_profile),
            task_id=args.task_id,
            request_cap=args.request_cap,
            # Preserve the no-redirect scope behavior: a redirect must be
            # re-checked, not followed implicitly.
            opener=urllib.request.build_opener(_NoRedirectHandler, urllib.request.ProxyHandler({})),
        )
        meta["rate_profile"] = governor.profile.name
        meta["request_ledger"] = str(governor.ledger.path)

    if args.url:
        if args.use_jsluice:
            warnings.append("--use-jsluice requires local files; URL mode uses the built-in analyzer")
        text = _fetch(args.url, args.profile, 15.0, MAX_RESPONSE_BYTES, governor=governor)
        found = scan_text(
            text, args.url, args.base_url or args.url,
            include_raw=args.write_raw_secrets, max_line_chars=args.max_line_chars,
        )
        for key in results:
            results[key].extend(found[key])
        truncated_lines += found.get("truncated_lines", 0)
        files_scanned = 1
        total_bytes = len(text.encode("utf-8"))
    else:
        root = Path(args.input)
        if not root.exists():
            print(f"error: input not found: {root}", file=sys.stderr)
            return 2
        files = _iter_files(root, args.include_glob, set(args.exclude_dir))
        if len(files) > args.max_files:
            warnings.append(f"file cap reached: scanning {args.max_files} of {len(files)} files")
            files = files[: args.max_files]
        for path in files:
            if total_bytes >= args.max_total_bytes:
                warnings.append(f"total byte cap reached at {total_bytes} bytes")
                break
            text, warning = _read_text(path, args.max_file_bytes)
            if warning:
                warnings.append(warning)
                continue
            if text is None:
                continue
            total_bytes += len(text.encode("utf-8"))
            files_scanned += 1
            rel = _relative(path)
            scanned_paths.append(path)
            if path.suffix.lower() == ".map":
                map_scanned, map_truncated = _scan_source_map(
                    path, text, args.base_url, results,
                    include_raw=args.write_raw_secrets, max_line_chars=args.max_line_chars,
                )
                source_maps += map_scanned
                truncated_lines += map_truncated
            found = scan_text(
                text, rel, args.base_url,
                include_raw=args.write_raw_secrets, max_line_chars=args.max_line_chars,
            )
            for key in results:
                results[key].extend(found[key])
            truncated_lines += found.get("truncated_lines", 0)

        if args.use_jsluice and scanned_paths:
            jsluice = _run_jsluice(
                scanned_paths, args.base_url, include_raw=args.write_raw_secrets
            )
            if jsluice is None:
                warnings.append("--use-jsluice requested but the jsluice binary is not installed; built-in analyzer used")
            else:
                jsluice_used = True
                results["endpoints"].extend(jsluice["endpoints"])
                results["secrets"].extend(jsluice["secrets"])
                warnings.extend(jsluice["warnings"])

    if truncated_lines:
        warnings.append(
            f"{truncated_lines} line(s) exceeded --max-line-chars {args.max_line_chars} and were truncated"
        )
    _dedupe(results)
    meta.update({
        "files_scanned": files_scanned,
        "source_maps": source_maps,
        "bytes_scanned": total_bytes,
        "max_line_chars": args.max_line_chars,
        "jsluice": jsluice_used,
    })
    counts = _write_outputs(results, meta, Path(args.output_dir), args.write_raw_secrets)
    payload = {
        "ok": True,
        "input": meta["input"],
        "output_dir": str(Path(args.output_dir)),
        "counts": counts,
        "files_scanned": files_scanned,
        "source_maps": source_maps,
        "jsluice": jsluice_used,
        "max_line_chars": args.max_line_chars,
        "warnings": warnings,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"files scanned: {files_scanned} | source maps: {source_maps}")
        print(f"endpoints: {counts['endpoints']} | params: {counts['params']} | secrets: {counts['secrets']}")
        print(f"output: {Path(args.output_dir)}")
        for warning in warnings:
            print(f"warning: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
