#!/usr/bin/env python3
"""Report which external recon/test tools are installed and suggest a pipeline.

The framework works without these binaries; this matrix makes the optional
layers explicit instead of silently skipping them.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL_VERSION = "1.0.0"

FIRST_PARTY = [
    ("tools/program_discovery.py", "pre-0", "HackerOne program shortlist from visible programs and structured scopes"),
    ("tools/engagement_switch.py", "pre-0", "Archive/restore one active program under engagements/<handle>"),
    ("tools/recon/master_recon.sh", "recon", "Subdomain/port/tech/cloud orchestrator"),
    ("tools/recon/passive_urls.py", "recon", "Wayback + Common Crawl + gau URL collection"),
    ("tools/spider/spider.sh", "crawl", "Mechanical crawl and sitemap"),
    ("tools/js_analyzer.py", "analysis", "JS endpoints, parameters, masked secrets"),
    ("tools/jwt_inspect.py", "analysis", "Offline JWT header/claim inspection; no verification, network, or cracking"),
    ("tools/sast_scan.py", "analysis", "Local-only Semgrep adapter; hypotheses only, explicit local ruleset"),
    ("tools/git_exposure.py", "exposure", "Scope-gated .git detection and index parsing"),
    ("tools/path_fuzzer.sh", "fuzz", "Hidden path discovery"),
    ("tools/param_discover.sh", "fuzz", "Hidden parameter discovery"),
    ("tools/nuclei_runner.sh", "scan", "Nuclei runner with custom templates"),
    ("tools/secret_scanner.sh", "secrets", "GitHub dorking + trufflehog"),
    ("tools/git_history_scan.py", "secrets", "Local clone history scan (trufflehog/gitleaks/git)"),
    ("tools/key_validator.py", "secrets", "Gated keyhacks-style identity checks"),
    ("tools/interactsh_launcher.sh", "oob", "OOB callback harness"),
    ("tools/android_emulator.sh", "mobile", "Pinned Android emulator lifecycle for in-scope APK runtime checks"),
    ("tools/obscura.py", "browser", "Pinned Obscura stealth headless engine (MCP/CDP/CLI) with scope-gated fetch and SSRF protection"),
]

EXTERNAL = [
    ("subfinder", "recon", "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", ["-version"]),
    ("amass", "recon", "go install -v github.com/owasp-amass/amass/v4/...@master", ["-version"]),
    ("dnsx", "recon", "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest", ["-version"]),
    ("naabu", "recon", "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", ["-version"]),
    ("httpx", "recon", "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest", ["-version"]),
    ("katana", "crawl", "go install -v github.com/projectdiscovery/katana/cmd/katana@latest", ["-version"]),
    ("gau", "crawl", "go install -v github.com/lc/gau/v2/cmd/gau@latest", ["--version"]),
    ("waybackurls", "crawl", "go install github.com/tomnomnom/waybackurls@latest", ["--help"]),
    ("ffuf", "fuzz", "go install github.com/ffuf/ffuf/v2@latest", ["-V"]),
    ("feroxbuster", "fuzz", "cargo install feroxbuster", ["--version"]),
    ("arjun", "fuzz", "pipx install arjun", ["--version"]),
    ("paramspider", "fuzz", "pipx install paramspider", ["--help"]),
    ("dalfox", "scan", "go install github.com/hahwul/dalfox/v2@latest", ["version"]),
    ("nuclei", "scan", "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", ["-version"]),
    ("cariddi", "scan", "go install -v github.com/edoardottt/cariddi/cmd/cariddi@latest", ["--help"]),
    ("jsluice", "analysis", "go install github.com/BishopFox/jsluice/cmd/jsluice@latest", ["--help"]),
    ("semgrep", "analysis", "pipx install semgrep==1.188.0", ["--version"]),
    ("trufflehog", "secrets", "brew install trufflesecurity/trufflehog/trufflehog", ["--version"]),
    ("gitleaks", "secrets", "brew install gitleaks", ["version"]),
    ("git-dumper", "exposure", "pipx install git-dumper", ["--help"]),
    ("sqlmap", "exploit", "pipx install sqlmap", ["--version"]),
    ("commix", "exploit", "https://github.com/commixproject/commix", ["--version"]),
    ("interactsh-client", "oob", "go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest", ["-version"]),
    ("wafw00f", "recon", "pipx install wafw00f", ["--version"]),
    ("whatweb", "recon", "apt install whatweb", ["--version"]),
    ("nomore403", "bypass", "go install github.com/devploit/nomore403@latest", ["--help"]),
    ("clairvoyance", "graphql", "pipx install clairvoyance", ["--help"]),
    ("subjack", "takeover", "go install github.com/haccer/subjack@latest", ["-h"]),
    ("apkleaks", "mobile", "pipx install apkleaks", ["--help"]),
    ("docker", "mobile", "https://docs.docker.com/engine/install/", ["--version"]),
    ("bbot", "framework", "pipx install bbot", ["--version"]),
    ("reconftw", "framework", "git clone https://github.com/six2dez/reconftw && ./install.sh", ["--help"]),
    ("osmedeus", "framework", "go install github.com/j3ssie/osmedeus@latest", ["version"]),
    ("rengine", "framework", "https://github.com/yogeshojha/rengine", ["--help"]),
]


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _version(command: str, args: list[str]) -> str | None:
    try:
        result = subprocess.run(
            [command, *args],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    output = (result.stdout or result.stderr or "").strip().splitlines()
    return output[0][:160] if output else None


def build_matrix() -> dict:
    external = []
    by_name = {}
    for name, category, install, version_args in EXTERNAL:
        path = shutil.which(name)
        entry = {
            "name": name,
            "category": category,
            "installed": bool(path),
            "path": path,
            "install": install,
            "version": _version(name, version_args) if path else None,
        }
        external.append(entry)
        by_name[name] = entry
    first_party = [
        {"name": name, "category": category, "description": description, "installed": True}
        for name, category, description in FIRST_PARTY
    ]
    categories = {}
    for entry in external:
        categories.setdefault(entry["category"], {"installed": 0, "missing": 0})
        key = "installed" if entry["installed"] else "missing"
        categories[entry["category"]][key] += 1
    return {
        "tool": "tool_matrix.py",
        "version": TOOL_VERSION,
        "checked_at": _now(),
        "first_party": first_party,
        "external": external,
        "categories": categories,
        "installed": [entry["name"] for entry in external if entry["installed"]],
        "missing": [entry["name"] for entry in external if not entry["installed"]],
    }


def suggested_pipeline(matrix: dict, domain: str = "example.com") -> list[str]:
    have = set(matrix["installed"])
    steps = []
    if "subfinder" in have and "httpx" in have:
        steps.append(f"subfinder -d {domain} -silent | httpx -silent -o recon/live.txt")
    steps.append(f"python3 tools/recon/passive_urls.py --domain {domain} --profile engagement/programs/<handle>.json")
    if "katana" in have:
        steps.append("katana -list recon/live.txt -jc -kf all -o recon/katana.txt")
    if "ffuf" in have:
        steps.append(f"ffuf -u https://{domain}/FUZZ -w wordlist.txt -mc 200,204,301,302,401,403 -rate 20 -o recon/ffuf.json")
    if "nuclei" in have:
        steps.append("python3 tools/nuclei_runner.sh --targets recon/live.txt --mode tech-stack --output-dir recon/nuclei")
    steps.append("python3 tools/js_analyzer.py --input engagement/spider --output-dir engagement/recon/js")
    steps.append("python3 tools/tool_matrix.py --write")
    return steps


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--write", action="store_true", help="write engagement/recon/tool_matrix.json")
    parser.add_argument("--output", default=str(ROOT / "engagement" / "recon" / "tool_matrix.json"))
    parser.add_argument("--pipeline", action="store_true", help="print a suggested pipeline")
    parser.add_argument("--domain", default="example.com")
    args = parser.parse_args(argv)

    matrix = build_matrix()
    if args.write:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(matrix, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        matrix["written_to"] = str(path)
    if args.pipeline:
        matrix["pipeline"] = suggested_pipeline(matrix, args.domain)
    if args.json:
        print(json.dumps(matrix, indent=2, sort_keys=True))
    else:
        print(f"external installed: {len(matrix['installed'])} | missing: {len(matrix['missing'])}")
        for category, counts in sorted(matrix["categories"].items()):
            print(f"  {category:<12} installed={counts['installed']:<2} missing={counts['missing']}")
        print("missing: " + (", ".join(matrix["missing"]) or "none"))
        if args.pipeline:
            print("\nSuggested pipeline:")
            for step in matrix["pipeline"]:
                print(f"  {step}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
