"""Paths, defaults and small shared helpers."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
SKILLS_DIR = REPO_ROOT / "skills"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def targets_dir() -> Path:
    d = Path(os.environ.get("HACKBOT_TARGETS", str(REPO_ROOT / "targets")))
    d.mkdir(parents=True, exist_ok=True)
    return d


def slugify(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-._")
    return s.lower() or "target"


def current_target_name(target: str | None = None) -> str:
    if target:
        return target
    env = os.environ.get("HACKBOT_TARGET")
    if env:
        return env
    cur = targets_dir() / ".current"
    if cur.exists():
        name = cur.read_text(encoding="utf-8").strip()
        if name:
            return name
    raise SystemExit(
        "No target selected. Run `hackbot init <name> --url <url>` or pass --target <name>."
    )


def target_dir(target: str | None = None) -> Path:
    name = current_target_name(target)
    d = targets_dir() / name
    if not d.exists():
        raise SystemExit(f"Target '{name}' does not exist at {d}. Run `hackbot init`.")
    return d


def set_current_target(name: str) -> None:
    (targets_dir() / ".current").write_text(name + "\n", encoding="utf-8")


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def append_jsonl(path: Path, item: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(item, ensure_ascii=False) + "\n")


def truncate(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]"
