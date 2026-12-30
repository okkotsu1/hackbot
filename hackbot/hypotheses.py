"""Hypothesis registry: open -> blocked / rejected / confirmed, with evidence."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .config import read_json, utc_now, write_json

STATUSES = ("open", "in_progress", "blocked", "rejected", "confirmed")
OPS_RE = re.compile(r"op_\d{3,}")


def _path(target_dir: Path) -> Path:
    return Path(target_dir) / "hypotheses.json"


def load(target_dir: Path) -> list[dict]:
    return read_json(_path(target_dir), []) or []


def save(target_dir: Path, items: list[dict]) -> None:
    write_json(_path(target_dir), items)


def next_id(items: list[dict]) -> str:
    nums = []
    for h in items:
        m = re.match(r"h_(\d+)$", str(h.get("id", "")))
        if m:
            nums.append(int(m.group(1)))
    return f"h_{(max(nums) + 1 if nums else 1):03d}"


def add_hypothesis(
    target_dir: Path,
    title: str,
    *,
    surface: str = "",
    mechanism: str = "",
    test_plan: str = "",
    confidence: str = "low",
    evidence_for: list[str] | None = None,
    evidence_against: list[str] | None = None,
    next_probe: str = "",
    hypothesis_id: str | None = None,
) -> dict:
    items = load(target_dir)
    hid = hypothesis_id or next_id(items)
    existing = next((h for h in items if h.get("id") == hid), None)
    now = utc_now()
    if existing:
        existing.update({
            "title": title or existing.get("title", ""),
            "surface": surface or existing.get("surface", ""),
            "mechanism": mechanism or existing.get("mechanism", ""),
            "test_plan": test_plan or existing.get("test_plan", ""),
            "confidence": confidence or existing.get("confidence", "low"),
            "next_probe": next_probe or existing.get("next_probe", ""),
            "updated_at": now,
        })
        if evidence_for:
            existing.setdefault("evidence_for", [])
            for e in evidence_for:
                if e not in existing["evidence_for"]:
                    existing["evidence_for"].append(e)
        if evidence_against:
            existing.setdefault("evidence_against", [])
            for e in evidence_against:
                if e not in existing["evidence_against"]:
                    existing["evidence_against"].append(e)
        save(target_dir, items)
        return existing
    item = {
        "id": hid,
        "title": title,
        "surface": surface,
        "mechanism": mechanism,
        "test_plan": test_plan,
        "confidence": confidence,
        "status": "open",
        "evidence_for": evidence_for or [],
        "evidence_against": evidence_against or [],
        "next_probe": next_probe,
        "attempts": 0,
        "created_at": now,
        "updated_at": now,
    }
    items.append(item)
    save(target_dir, items)
    return item


def update_hypothesis(
    target_dir: Path,
    hid: str,
    *,
    status: str | None = None,
    note: str | None = None,
    evidence_for: list[str] | None = None,
    evidence_against: list[str] | None = None,
    next_probe: str | None = None,
    confidence: str | None = None,
    finding_id: str | None = None,
) -> dict:
    items = load(target_dir)
    h = next((x for x in items if x.get("id") == hid), None)
    if not h:
        raise SystemExit(f"Hypothesis {hid} not found")
    if status is not None:
        if status not in STATUSES:
            raise SystemExit(f"Invalid status '{status}'. Use one of: {', '.join(STATUSES)}")
        h["status"] = status
        h["attempts"] = int(h.get("attempts", 0)) + 1
    if note:
        h.setdefault("notes", [])
        h["notes"].append({"at": utc_now(), "text": note})
    for key, vals in (("evidence_for", evidence_for), ("evidence_against", evidence_against)):
        if vals:
            h.setdefault(key, [])
            for v in vals:
                if v not in h[key]:
                    h[key].append(v)
    if next_probe is not None:
        h["next_probe"] = next_probe
    if confidence is not None:
        h["confidence"] = confidence
    if finding_id:
        h["finding_id"] = finding_id
    h["updated_at"] = utc_now()
    save(target_dir, items)
    return h


def render_table(items: list[dict]) -> str:
    if not items:
        return "No hypotheses recorded yet.\n"
    lines = [
        "| ID | Status | Conf | Surface | Title | Next probe |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for h in items:
        lines.append(
            f"| {h['id']} | {h.get('status')} | {h.get('confidence', '')} | "
            f"{(h.get('surface') or '').replace('|', '/')} | {(h.get('title') or '').replace('|', '/')} | "
            f"{(h.get('next_probe') or '').replace('|', '/')} |"
        )
    return "\n".join(lines) + "\n"
