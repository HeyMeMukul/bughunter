"""Regression tests for authenticated curl policy.

Authenticated requests must never follow a redirect (a 3xx would forward the
session cookie to another origin) and every response must be size-capped so a
hostile endpoint cannot exhaust memory or disk. The scripts build a shared
``CURL_ARGS`` array; these tests execute that build block in bash and inspect
the actual arguments instead of trusting comments.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [
    "tools/spider/spider.sh",
    "tools/spider/spider_comprehension.sh",
    "tools/path_fuzzer.sh",
    "tools/param_discover.sh",
    "tools/waf_detect.sh",
]
END_MARKER = '[ -n "$EXTRA_HEADER" ] && CURL_ARGS+=(-H "$EXTRA_HEADER")'
BARE_L_FLAG = re.compile(r"(^|[^A-Za-z0-9_-])-L([^A-Za-z0-9_-]|$)")


def _curl_args(script: str, authenticated: bool) -> list[str]:
    text = (ROOT / script).read_text(encoding="utf-8")
    start = text.index("CURL_ARGS=(")
    end = text.index(END_MARKER) + len(END_MARKER)
    block = text[start:end]
    cookie = "sid=test-session" if authenticated else ""
    harness = "\n".join(
        [
            "set -u",
            f"AUTH_COOKIE={cookie!r}",
            "EXTRA_HEADER=''",
            block,
            'printf "%s\\n" "${CURL_ARGS[@]}"',
        ]
    )
    result = subprocess.run(
        ["bash", "-c", harness],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return [line for line in result.stdout.splitlines() if line]


def _value_after(args: list[str], flag: str) -> str:
    index = args.index(flag)
    assert index + 1 < len(args), f"{flag} has no value in {args}"
    return args[index + 1]


@pytest.mark.parametrize("script", SCRIPTS)
def test_authenticated_curl_refuses_redirects(script):
    args = _curl_args(script, authenticated=True)
    has_cookie = "-b" in args or any(arg.lower().startswith("cookie:") for arg in args)
    assert has_cookie, f"{script}: authenticated call has no cookie argument"
    assert "--max-redirs" in args, f"{script}: authenticated call has no redirect bound"
    assert _value_after(args, "--max-redirs") == "0"
    assert "-L" not in args, f"{script}: authenticated call must not follow redirects"


@pytest.mark.parametrize("script", SCRIPTS)
def test_every_curl_call_has_a_file_size_cap(script):
    for authenticated in (True, False):
        args = _curl_args(script, authenticated)
        assert "--max-filesize" in args, f"{script}: missing --max-filesize"
        limit = _value_after(args, "--max-filesize")
        assert limit.isdigit() and int(limit) > 0, f"{script}: bad --max-filesize {limit}"


@pytest.mark.parametrize("script", SCRIPTS)
def test_unauthenticated_follow_is_bounded(script):
    args = _curl_args(script, authenticated=False)
    assert "-L" in args
    assert _value_after(args, "--max-redirs").isdigit()
    assert 1 <= int(_value_after(args, "--max-redirs")) <= 5


@pytest.mark.parametrize("script", SCRIPTS)
def test_scripts_never_use_a_bare_dash_L(script):
    for number, line in enumerate((ROOT / script).read_text(encoding="utf-8").splitlines(), start=1):
        if BARE_L_FLAG.search(line) and "--max-redirs" not in line:
            pytest.fail(f"{script}:{number}: -L without --max-redirs: {line.strip()}")
