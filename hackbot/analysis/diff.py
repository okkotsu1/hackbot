"""Consistent comparison of two saved responses (JSON-aware, records exclusions)."""
from __future__ import annotations

import difflib
import fnmatch
import json
import re
from pathlib import Path
from typing import Any

DEFAULT_IGNORE_PATTERNS = [
    r"timestamp", r"^time$", r"^date$", r"datetime", r"created_?at", r"updated_?at", r"deleted_?at",
    r"^expires", r"started_?at", r"ended_?at", r"received_?at", r"generated_?at", r"server_?time",
    r"request_?id", r"trace_?id", r"span_?id", r"correlation_?id", r"^nonce$", r"csrf", r"xsrf",
    r"^etag$", r"last-?modified", r"server-?timing", r"^date$", r"x-request-id", r"^set-cookie$",
]
DEFAULT_IGNORE_RE = [re.compile(p, re.I) for p in DEFAULT_IGNORE_PATTERNS]


def _is_ignored(path: str, key: str, extra: list[str], use_default: bool) -> str | None:
    lp = path.lower()
    lk = str(key).lower()
    for pat in extra:
        pat_l = pat.lower()
        if pat_l == lk or fnmatch.fnmatchcase(lp, pat_l) or fnmatch.fnmatchcase(lk, pat_l):
            return "user-ignored"
    if use_default:
        for rx in DEFAULT_IGNORE_RE:
            if rx.search(lk):
                return "dynamic-field"
    return None


def diff_json(
    a: Any,
    b: Any,
    *,
    ignore_fields: list[str] | None = None,
    default_ignore: bool = True,
    max_diffs: int = 300,
) -> dict:
    extra = ignore_fields or []
    differences: list[dict] = []
    excluded: list[dict] = []

    def add_diff(path: str, change: str, left: Any = None, right: Any = None) -> None:
        if len(differences) >= max_diffs:
            return
        differences.append({
            "path": path or "$",
            "change": change,
            "left": _short(left),
            "right": _short(right),
        })

    def walk(x: Any, y: Any, path: str) -> None:
        if isinstance(x, dict) and isinstance(y, dict):
            keys = sorted(set(x.keys()) | set(y.keys()), key=str)
            for k in keys:
                p = f"{path}.{k}" if path else str(k)
                reason = _is_ignored(p, str(k), extra, default_ignore)
                if reason:
                    if k in x or k in y:
                        excluded.append({"path": p, "field": str(k), "reason": reason,
                                         "present_in": "both" if (k in x and k in y) else ("left" if k in x else "right")})
                    continue
                if k not in x:
                    add_diff(p, "added", None, y[k])
                elif k not in y:
                    add_diff(p, "removed", x[k], None)
                else:
                    walk(x[k], y[k], p)
            return
        if isinstance(x, list) and isinstance(y, list):
            if len(x) != len(y):
                add_diff(path, "list_length", {"length": len(x)}, {"length": len(y)})
            for idx in range(min(len(x), len(y))):
                walk(x[idx], y[idx], f"{path}[{idx}]")
            for idx in range(min(len(x), len(y)), len(x)):
                add_diff(f"{path}[{idx}]", "removed", x[idx], None)
            for idx in range(min(len(x), len(y)), len(y)):
                add_diff(f"{path}[{idx}]", "added", None, y[idx])
            return
        if type(x) is not type(y):
            add_diff(path, "type_changed", x, y)
            return
        if x != y:
            add_diff(path, "changed", x, y)

    walk(a, b, "")
    return {
        "identical": len(differences) == 0,
        "mode": "json",
        "differences": differences,
        "difference_count": len(differences),
        "truncated": len(differences) >= max_diffs,
        "excluded_fields": excluded,
        "summary": f"{len(differences)} difference(s); {len(excluded)} field(s) excluded from comparison",
    }


def _short(value: Any, limit: int = 240) -> Any:
    try:
        s = json.dumps(value, ensure_ascii=False)
    except Exception:
        s = str(value)
    if len(s) > limit:
        return s[: limit - 3] + "..."
    try:
        return json.loads(s)
    except Exception:
        return s


def diff_text(
    a: str,
    b: str,
    *,
    ignore_line_patterns: list[str] | None = None,
    max_lines: int = 200,
) -> dict:
    a_lines = a.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    b_lines = b.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    regexes = [re.compile(p) for p in (ignore_line_patterns or [])]
    excluded_count = 0
    if regexes:
        def norm(lines: list[str]) -> list[str]:
            nonlocal excluded_count
            out = []
            for ln in lines:
                if any(rx.search(ln) for rx in regexes):
                    excluded_count += 1
                    out.append("<excluded-dynamic-line>")
                else:
                    out.append(ln)
            return out

        a_cmp, b_cmp = norm(a_lines), norm(b_lines)
    else:
        a_cmp, b_cmp = a_lines, b_lines
    ud = list(difflib.unified_diff(a_cmp, b_cmp, fromfile="left", tofile="right", lineterm="", n=2))
    added = sum(1 for ln in ud if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in ud if ln.startswith("-") and not ln.startswith("---"))
    identical = a == b if not regexes else a_cmp == b_cmp
    truncated = len(ud) > max_lines
    return {
        "identical": identical,
        "mode": "text",
        "differences": [],
        "difference_count": added + removed,
        "added_lines": added,
        "removed_lines": removed,
        "excluded_lines": excluded_count,
        "excluded_fields": [],
        "unified_diff": "\n".join(ud[:max_lines]),
        "truncated": truncated,
        "summary": f"+{added} / -{removed} line(s); {excluded_count} line(s) excluded (truncated={truncated})",
    }


def compare_responses(
    left: str | bytes,
    right: str | bytes,
    *,
    ignore_fields: list[str] | None = None,
    default_ignore: bool = True,
    ignore_line_patterns: list[str] | None = None,
    content_type: str = "",
) -> dict:
    if isinstance(left, bytes):
        left = left.decode("utf-8", "replace")
    if isinstance(right, bytes):
        right = right.decode("utf-8", "replace")
    is_json_hint = "json" in (content_type or "").lower()
    try:
        ja, jb = json.loads(left), json.loads(right)
        return diff_json(ja, jb, ignore_fields=ignore_fields, default_ignore=default_ignore)
    except Exception:
        pass
    return diff_text(left, right, ignore_line_patterns=ignore_line_patterns)


def compare_files(
    path_a: Path | str,
    path_b: Path | str,
    *,
    ignore_fields: list[str] | None = None,
    default_ignore: bool = True,
    ignore_line_patterns: list[str] | None = None,
) -> dict:
    a = Path(path_a).read_text(encoding="utf-8", errors="replace")
    b = Path(path_b).read_text(encoding="utf-8", errors="replace")
    out = compare_responses(a, b, ignore_fields=ignore_fields, default_ignore=default_ignore,
                            ignore_line_patterns=ignore_line_patterns)
    out["left_file"] = str(path_a)
    out["right_file"] = str(path_b)
    return out
