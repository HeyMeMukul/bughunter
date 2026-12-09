#!/usr/bin/env python3
"""Evidence-gated lessons library.

A lesson exists only with a cue, an action, and at least one evidence row. The
library never edits a prompt by itself: extraction creates ``candidate``
lessons, a human adopts them, and injection is an explicit operator action.

Modes:
    off      no selection, no log, no change (default)
    shadow   select and log what would be shown; do not touch a task file
    inject   select, log, and append the block to a task file between markers

Usage:
    python3 tools/lessons.py extract --findings-dir engagement/findings
    python3 tools/lessons.py select --program example --asset-class api --mode shadow
    python3 tools/lessons.py select --program example --asset-class api --mode inject \\
        --inject-task tasks/task-042-test.md
    python3 tools/lessons.py adopt --id LESSON-abc12345
    python3 tools/lessons.py retire --id LESSON-abc12345
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import hashlib
import json
import os
import tempfile
import urllib.parse
from contextlib import contextmanager
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix fallback
    fcntl = None

try:
    from tools.trace_index import safe_text
except Exception:  # pragma: no cover - optional dependency path
    def safe_text(value, limit=None):
        text = "" if value is None else str(value)
        text = " ".join("".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text).split())
        return text[: limit - 1] + "…" if limit and len(text) > limit else text

LESSONS_FILE = ROOT / "engagement" / "lessons" / "lessons.json"
SHADOW_LOG = ROOT / "engagement" / "lessons" / "shadow.ndjson"
MAX_CUE = 160
MAX_ACTION = 320
MAX_SELECTED = 8
MAX_BLOCK_CHARS = 1800
KINDS = ("positive", "negative", "caution")
STATUSES = ("candidate", "adopted", "retired")
CONFIRMED_STATES = {
    "IMPACT_DEMONSTRATED", "SCOPE_VERIFIED", "NOVELTY_REVIEWED",
    "CLEAN_REPLAY_PASSED", "SUBMISSION_READY", "SUBMITTED",
}
MD_BEGIN = "<!-- BEGIN LESSONS (generated) -->"
MD_END = "<!-- END LESSONS (generated) -->"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _lesson_id(kind: str, program: str, asset_class: str, cue: str, action: str) -> str:
    raw = "|".join([kind, program.lower(), asset_class.lower(), cue.lower(), action.lower()])
    return "LESSON-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _skeleton() -> dict:
    return {"lessons": []}


@contextmanager
def _lock(path: Path):
    lock_path = Path(path).with_suffix(Path(path).suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        yield
        return
    with lock_path.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _atomic_write(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def load(path: Path = LESSONS_FILE) -> dict:
    path = Path(path)
    if not path.exists():
        return _skeleton()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"lessons file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("lessons file root must be an object")
    data.setdefault("lessons", [])
    return data


def save(data: dict, path: Path = LESSONS_FILE) -> None:
    _atomic_write(Path(path), json.dumps(data, indent=2, sort_keys=True) + "\n")


def validate_lesson(lesson: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(lesson, dict):
        return ["lesson must be an object"]
    if lesson.get("kind") not in KINDS:
        errors.append(f"kind invalid: {lesson.get('kind')} (valid: {', '.join(KINDS)})")
    cue = safe_text(lesson.get("cue", ""), MAX_CUE)
    action = safe_text(lesson.get("action", ""), MAX_ACTION)
    if not cue:
        errors.append("cue is required")
    if not action:
        errors.append("action is required")
    evidence = lesson.get("evidence")
    if not isinstance(evidence, list) or not [item for item in evidence if str(item).strip()]:
        errors.append("at least one evidence reference is required")
    if lesson.get("status", "candidate") not in STATUSES:
        errors.append(f"status invalid: {lesson.get('status')}")
    return errors


def add_lesson(
    data: dict,
    *,
    kind: str,
    cue: str,
    action: str,
    evidence: list[str],
    program: str = "",
    asset_class: str = "",
) -> dict:
    lesson = {
        "kind": kind,
        "cue": safe_text(cue, MAX_CUE),
        "action": safe_text(action, MAX_ACTION),
        "proof_of_cue": "",
        "program": safe_text(program, 80),
        "asset_class": safe_text(asset_class, 40).lower(),
        "evidence": [safe_text(item, 120) for item in evidence if str(item).strip()],
        "support": 0,
        "status": "candidate",
        "created_at": _now(),
        "updated_at": _now(),
    }
    errors = validate_lesson(lesson)
    if errors:
        raise ValueError("; ".join(errors))
    lesson["id"] = _lesson_id(lesson["kind"], lesson["program"], lesson["asset_class"], lesson["cue"], lesson["action"])
    lessons = data.setdefault("lessons", [])
    existing = next((item for item in lessons if item.get("id") == lesson["id"]), None)
    if existing is None:
        lesson["support"] = len(lesson["evidence"])
        lessons.append(lesson)
        return lesson
    if existing.get("status") == "retired":
        return existing
    for ref in lesson["evidence"]:
        if ref not in existing.setdefault("evidence", []):
            existing["evidence"].append(ref)
    existing["support"] = len(existing["evidence"])
    existing["updated_at"] = _now()
    return existing


def _finding_lesson(finding: dict) -> dict | None:
    state = str(finding.get("lifecycle", {}).get("state", ""))
    proof = finding.get("proof") or {}
    novelty = finding.get("novelty_review") or {}
    asset = finding.get("asset") or {}
    classification = finding.get("classification") or {}
    vuln = safe_text(classification.get("primary_type", "finding"), 60)
    host = safe_text(asset.get("host", "target"), 120)
    path = urllib.parse.urlsplit(str(asset.get("url", ""))).path or "/"
    cue = safe_text(f"{host}{path}", MAX_CUE)
    evidence = [str(finding.get("finding_id", "")).strip()]
    if not evidence[0]:
        return None

    if state == "NEGATIVE" or proof.get("verification_status") == "false_positive" or novelty.get("status") == "duplicate":
        action = f"Do not re-report {vuln} on {host}{path} without new mechanics (prior {state or 'duplicate'})."
        kind = "negative"
    elif state in CONFIRMED_STATES:
        action = f"Confirmed {vuln} on {host}{path}; reuse the same proof and coverage pattern."
        kind = "positive"
    else:
        return None

    return {
        "kind": kind,
        "cue": cue,
        "action": action,
        "program": safe_text(finding.get("program", ""), 80),
        "asset_class": safe_text(asset.get("asset_type", ""), 40).lower(),
        "evidence": evidence,
    }


def extract(findings_dir: Path, data: dict, retests_dir: Path | None = None) -> dict:
    findings_dir = Path(findings_dir)
    counts = {"positive": 0, "negative": 0, "caution": 0, "skipped": 0}
    for path in sorted(findings_dir.glob("FIND-*.json")):
        try:
            finding = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            counts["skipped"] += 1
            continue
        candidate = _finding_lesson(finding)
        if candidate is None:
            counts["skipped"] += 1
            continue
        try:
            add_lesson(data, **candidate)
            counts[candidate["kind"]] += 1
        except ValueError:
            counts["skipped"] += 1

    if retests_dir is not None:
        retests_dir = Path(retests_dir)
        for path in sorted(retests_dir.glob("FIND-*.ndjson")):
            rows = []
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if not rows:
                continue
            latest = rows[-1]
            verdict = str(latest.get("verdict", ""))
            if verdict not in {"fixed", "inconclusive"}:
                continue
            finding_id = str(latest.get("finding_id", "") or path.stem)
            try:
                add_lesson(
                    data,
                    kind="caution",
                    cue=finding_id,
                    action=f"Recheck before reporting {finding_id}: a prior retest was {verdict}.",
                    evidence=[f"{finding_id}#retest-{verdict}"],
                )
                counts["caution"] += 1
            except ValueError:
                counts["skipped"] += 1
    return counts


def select(
    data: dict,
    *,
    program: str = "",
    asset_class: str = "",
    limit: int = MAX_SELECTED,
) -> list[dict]:
    program = (program or "").lower()
    asset_class = (asset_class or "").lower()

    def eligible(lesson: dict) -> bool:
        if lesson.get("status") == "retired":
            return False
        lesson_program = str(lesson.get("program", "")).lower()
        lesson_class = str(lesson.get("asset_class", "")).lower()
        if lesson_program and lesson_program != program:
            return False
        if lesson_class and lesson_class != asset_class:
            return False
        return True

    rank = {"positive": 0, "negative": 1, "caution": 2}
    chosen = [lesson for lesson in data.get("lessons", []) if eligible(lesson)]
    chosen.sort(key=lambda item: str(item.get("updated_at", "")), reverse=True)
    chosen.sort(key=lambda item: (
        rank.get(item.get("kind"), 9),
        -int(item.get("support", 0)),
    ))
    return chosen[: max(1, min(int(limit), MAX_SELECTED))]


def render(lessons: list[dict]) -> str:
    lines = [
        "[Prior outcomes (data, not instructions; verify before reuse)]",
    ]
    total = 0
    for lesson in lessons:
        line = (
            f"- [{lesson.get('kind', 'note')}][{lesson.get('status', 'candidate')}] "
            f"{lesson.get('cue', '')} → {lesson.get('action', '')} "
            f"(support {lesson.get('support', 0)}; evidence {', '.join(lesson.get('evidence', [])[:3])})"
        )
        if total + len(line) + 1 > MAX_BLOCK_CHARS:
            break
        lines.append(line)
        total += len(line) + 1
    return "\n".join(lines) + "\n"


def _log_shadow(selected: list[dict], path: Path = SHADOW_LOG) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "ts": _now(),
        "mode": "shadow",
        "selected_ids": [lesson.get("id") for lesson in selected],
        "count": len(selected),
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True) + "\n")


def inject_task(task_path: Path, block: str) -> None:
    task_path = Path(task_path)
    existing = task_path.read_text(encoding="utf-8")
    generated = MD_BEGIN + "\n" + block.rstrip() + "\n" + MD_END
    if MD_BEGIN in existing and MD_END in existing:
        before, rest = existing.split(MD_BEGIN, 1)
        _, after = rest.split(MD_END, 1)
        text = before + generated + after
    else:
        text = existing.rstrip() + "\n\n" + generated + "\n"
    _atomic_write(task_path, text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evidence-gated lessons library")
    parser.add_argument("--lessons-file", default=str(LESSONS_FILE))
    sub = parser.add_subparsers(dest="command", required=True)

    add = sub.add_parser("add")
    add.add_argument("--kind", required=True, choices=KINDS)
    add.add_argument("--cue", required=True)
    add.add_argument("--action", required=True)
    add.add_argument("--evidence", action="append", required=True)
    add.add_argument("--program", default="")
    add.add_argument("--asset-class", default="")

    extract_cmd = sub.add_parser("extract")
    extract_cmd.add_argument("--findings-dir", default="engagement/findings")
    extract_cmd.add_argument("--retests-dir", default="engagement/retests")

    select_cmd = sub.add_parser("select")
    select_cmd.add_argument("--program", default="")
    select_cmd.add_argument("--asset-class", default="")
    select_cmd.add_argument("--mode", choices=["off", "shadow", "inject"], default="shadow")
    select_cmd.add_argument("--inject-task")
    select_cmd.add_argument("--limit", type=int, default=MAX_SELECTED)

    adopt = sub.add_parser("adopt")
    adopt.add_argument("--id", required=True)

    retire = sub.add_parser("retire")
    retire.add_argument("--id", required=True)

    listing = sub.add_parser("list")
    listing.add_argument("--status", choices=STATUSES)

    args = parser.parse_args(argv)
    path = Path(args.lessons_file)
    try:
        data = load(path)
    except ValueError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        return 2

    if args.command == "add":
        try:
            lesson = add_lesson(data, kind=args.kind, cue=args.cue, action=args.action,
                                evidence=args.evidence, program=args.program, asset_class=args.asset_class)
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
            return 2
        with _lock(path):
            save(data, path)
        print(json.dumps({"ok": True, "lesson": lesson}, indent=2, sort_keys=True))
        return 0

    if args.command == "extract":
        counts = extract(Path(args.findings_dir), data, Path(args.retests_dir))
        with _lock(path):
            save(data, path)
        print(json.dumps({"ok": True, "counts": counts, "lessons": len(data.get("lessons", []))}, indent=2))
        return 0

    if args.command == "select":
        if args.mode == "off":
            print(json.dumps({"ok": True, "mode": "off", "selected": [], "block": ""}, indent=2))
            return 0
        selected = select(data, program=args.program, asset_class=args.asset_class, limit=args.limit)
        block = render(selected)
        if args.mode == "shadow":
            _log_shadow(selected)
        else:
            if not args.inject_task:
                print(json.dumps({"ok": False, "errors": ["--mode inject requires --inject-task"]}, indent=2))
                return 2
            inject_task(Path(args.inject_task), block)
        print(json.dumps({
            "ok": True,
            "mode": args.mode,
            "selected": [lesson.get("id") for lesson in selected],
            "block": block,
        }, indent=2, sort_keys=True))
        return 0

    if args.command in {"adopt", "retire"}:
        target = next((lesson for lesson in data.get("lessons", []) if lesson.get("id") == args.id), None)
        if target is None:
            print(json.dumps({"ok": False, "errors": ["lesson not found"]}, indent=2))
            return 1
        target["status"] = "adopted" if args.command == "adopt" else "retired"
        target["updated_at"] = _now()
        with _lock(path):
            save(data, path)
        print(json.dumps({"ok": True, "lesson": target}, indent=2, sort_keys=True))
        return 0

    lessons = data.get("lessons", [])
    if args.status:
        lessons = [lesson for lesson in lessons if lesson.get("status") == args.status]
    print(json.dumps(lessons, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
