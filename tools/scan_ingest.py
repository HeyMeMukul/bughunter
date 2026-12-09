#!/usr/bin/env python3
"""Scanner output ingestion.

Parses nmap XML, nuclei JSONL, httpx JSONL and ffuf JSON into normalized
assets and typed facts. Only typed fields become summaries; every free-text
field the target can shape (banner, product, title, template name, extracted
value, redirect location) is kept as one inert quoted string in the fact
detail. The parser never executes or follows target text.

Usage:
    python3 tools/scan_ingest.py --input nmap.xml --output engagement/recon/nmap.ingest.json
    python3 tools/scan_ingest.py --input nuclei.jsonl --source nuclei --output ...
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import xml.etree.ElementTree as ET

MAX_ITEMS = 50_000
NOTABLE_MAX = 20


def _one_line(value: object, limit: int | None = None) -> str:
    text = "" if value is None else str(value)
    text = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    text = " ".join(text.split())
    if limit and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _quote(value: object, limit: int = 500) -> str:
    """A free-text field as one JSON-quoted inert string."""
    return json.dumps(_one_line(value, limit), ensure_ascii=False)


class Ingest:
    def __init__(self, max_items: int = MAX_ITEMS):
        self.max_items = max_items
        self.assets: list[dict] = []
        self.facts: list[dict] = []
        self.notable: dict[str, list[str]] = {}
        self._seen_assets: set[tuple] = set()
        self._seen_facts: set[tuple] = set()
        self.counts = {"assets": 0, "facts": 0, "skipped": 0, "over_cap": 0}
        self.truncated = False

    def _full(self) -> bool:
        if len(self.assets) + len(self.facts) >= self.max_items:
            self.counts["over_cap"] += 1
            self.truncated = True
            return True
        return False

    def asset(self, **fields) -> None:
        if self._full():
            return
        key = (
            _one_line(fields.get("host", "")),
            _one_line(fields.get("url", "")),
            _one_line(fields.get("ip", "")),
            _one_line(fields.get("port", "")),
            _one_line(fields.get("service", "")),
        )
        if key in self._seen_assets:
            return
        self._seen_assets.add(key)
        item = {
            "host": _one_line(fields.get("host", "")),
            "url": _one_line(fields.get("url", "")),
            "ip": _one_line(fields.get("ip", "")),
            "port": _one_line(fields.get("port", "")),
            "service": _one_line(fields.get("service", "")),
            "source": _one_line(fields.get("source", ""), 40),
            "type": _one_line(fields.get("type", "")),
        }
        self.assets.append(item)
        self.counts["assets"] += 1

    def fact(self, summary: str, detail: dict | str) -> None:
        if self._full():
            return
        summary_safe = _one_line(summary, 400)
        raw = detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True)
        key = (summary_safe, raw[:500])
        if key in self._seen_facts:
            return
        self._seen_facts.add(key)
        self.facts.append({
            "summary": summary_safe,
            "detail": _quote(raw, 2000),
            "source": "tool_output",
        })
        self.counts["facts"] += 1

    def note(self, kind: str, value: object) -> None:
        bucket = self.notable.setdefault(kind, [])
        if len(bucket) < NOTABLE_MAX:
            safe = _one_line(value, 300)
            if safe:
                bucket.append(safe)

    def result(self) -> dict:
        return {
            "assets": self.assets,
            "facts": self.facts,
            "notable": self.notable,
            "counts": self.counts,
            "truncated": self.truncated,
            "mode": "typed-fields-only",
        }


def ingest_nmap(path: Path, ingest: Ingest) -> None:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ValueError(f"invalid nmap XML: {exc}") from exc
    for host in root.findall(".//host"):
        ip = ""
        for address in host.findall("address"):
            if address.get("addrtype") in {"ipv4", "ipv6"}:
                ip = address.get("addr", "")
                break
        hostname = ""
        for item in host.findall(".//hostname"):
            hostname = item.get("name", "")
            if hostname:
                ingest.note("hostname", hostname)
                break
        stored_host = hostname or ip
        if not stored_host:
            ingest.counts["skipped"] += 1
            continue
        ingest.asset(host=stored_host, ip=ip, source="nmap", type="host")
        for port in host.findall(".//port"):
            protocol = port.get("protocol", "")
            portid = port.get("portid", "")
            state = port.find("state")
            service = port.find("service")
            state_value = state.get("state", "") if state is not None else ""
            service_name = service.get("name", "") if service is not None else ""
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            ingest.asset(
                host=stored_host, ip=ip, port=portid, service=service_name,
                source="nmap", type="service",
            )
            ingest.fact(
                f"nmap {stored_host}:{portid}/{protocol} {state_value} {service_name}".strip(),
                {"host": stored_host, "ip": ip, "port": portid, "protocol": protocol,
                 "state": state_value, "service": service_name,
                 "product": _quote(product, 200), "version": _quote(version, 200)},
            )
            if product or version:
                ingest.note("product", f"{product} {version}".strip())


def _load_jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def _load_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def ingest_nuclei(path: Path, ingest: Ingest) -> None:
    for row in _load_jsonl(path):
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        template = row.get("template-id") or row.get("templateID") or ""
        name = info.get("name") or ""
        severity = info.get("severity") or ""
        host = row.get("host") or row.get("matched-at") or ""
        matched = row.get("matched-at") or ""
        if not host:
            ingest.counts["skipped"] += 1
            continue
        ingest.asset(host=host, url=matched, source="nuclei", type="url")
        ingest.fact(
            f"nuclei {template} {severity} on {host}".strip(),
            {"template": _quote(template, 200), "name": _quote(name, 200),
             "severity": _quote(severity, 40), "host": host, "matched_at": matched,
             "matcher": _quote(row.get("matcher-name", ""), 120),
             "extracted": _quote(", ".join(map(str, row.get("extracted-results") or [])), 300)},
        )
        ingest.note("template", name or template)
        for extracted in row.get("extracted-results") or []:
            ingest.note("extracted", extracted)


def ingest_httpx(path: Path, ingest: Ingest) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(text)
        rows = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    except json.JSONDecodeError:
        rows = _load_jsonl(path)
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = row.get("url") or row.get("input") or ""
        host = row.get("host") or row.get("input") or ""
        if not url and not host:
            ingest.counts["skipped"] += 1
            continue
        ingest.asset(host=host, url=url, ip=row.get("host_ip", ""), port=str(row.get("port", "")),
                     service=row.get("webserver", ""), source="httpx", type="url")
        ingest.fact(
            f"httpx {row.get('status_code', '')} {url or host}",
            {"url": url, "host": host, "status": row.get("status_code"),
             "title": _quote(row.get("title", ""), 300), "webserver": _quote(row.get("webserver", ""), 200),
             "tech": _quote(", ".join(map(str, row.get("tech") or [])), 300),
             "content_length": row.get("content_length")},
        )
        ingest.note("title", row.get("title", ""))
        for tech in row.get("tech") or []:
            ingest.note("tech", tech)


def ingest_ffuf(path: Path, ingest: Ingest) -> None:
    data = _load_json(path)
    rows = data.get("results", []) if isinstance(data, dict) else []
    if not isinstance(rows, list):
        return
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = row.get("url") or ""
        if not url:
            ingest.counts["skipped"] += 1
            continue
        ingest.asset(host=url, url=url, source="ffuf", type="url")
        ingest.fact(
            f"ffuf {row.get('status', '')} {url} ({row.get('length', '')} bytes)",
            {"url": url, "status": row.get("status"), "length": row.get("length"),
             "words": row.get("words"), "lines": row.get("lines"),
             "content_type": _quote(row.get("content-type", ""), 120),
             "redirect": _quote(row.get("redirectlocation", ""), 500)},
        )
        ingest.note("redirect", row.get("redirectlocation", ""))


def ingest_file(path: Path, source: str = "auto", max_items: int = MAX_ITEMS) -> dict:
    path = Path(path)
    if not path.exists():
        raise ValueError(f"input not found: {path}")
    if source == "auto":
        suffix = path.suffix.lower()
        if suffix == ".xml":
            source = "nmap"
        elif suffix == ".jsonl":
            first = next((line for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()), "")
            source = "nuclei" if '"template-id"' in first or '"info"' in first else "httpx"
        elif suffix == ".json":
            text = path.read_text(encoding="utf-8", errors="replace")
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                source = "ffuf"
            else:
                if isinstance(data, dict) and isinstance(data.get("results"), list):
                    source = "ffuf"
                elif isinstance(data, list) and any(isinstance(row, dict) and ("status_code" in row or "url" in row) for row in data):
                    source = "httpx"
                elif isinstance(data, dict) and ("status_code" in data or "url" in data):
                    source = "httpx"
                else:
                    source = "ffuf"
        else:
            raise ValueError(f"cannot detect source for {path}; pass --source")
    ingest = Ingest(max_items)
    if source == "nmap":
        ingest_nmap(path, ingest)
    elif source == "nuclei":
        ingest_nuclei(path, ingest)
    elif source == "httpx":
        ingest_httpx(path, ingest)
    elif source == "ffuf":
        ingest_ffuf(path, ingest)
    else:
        raise ValueError(f"unknown source: {source}")
    result = ingest.result()
    result["source"] = source
    result["input"] = str(path)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize scanner output")
    parser.add_argument("--input", required=True)
    parser.add_argument("--source", choices=["auto", "nmap", "nuclei", "httpx", "ffuf"], default="auto")
    parser.add_argument("--output")
    parser.add_argument("--max-items", type=int, default=MAX_ITEMS)
    args = parser.parse_args(argv)
    try:
        result = ingest_file(Path(args.input), args.source, args.max_items)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
