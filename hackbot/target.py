"""Target workspace lifecycle: init, load, brief rendering."""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

from .config import REPO_ROOT, read_json, set_current_target, slugify, targets_dir, utc_now, write_json
from .scope import DEFAULT_METHODS

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates" / "target"
SUB_DIRS = [
    "evidence/ops", "evidence/raw", "recon", "recon/pages", "js", "findings",
    "sessions/prompts", "logs", "source", "matrix", "report",
]


def _render_template(name: str, values: dict[str, str]) -> str:
    text = (TEMPLATE_DIR / name).read_text(encoding="utf-8")
    for key, val in values.items():
        text = text.replace("{{" + key + "}}", val)
    return text


def normalize_host_pattern(host: str, scheme: str | None = None) -> str:
    host = host.strip()
    if not host:
        raise ValueError("empty host pattern")
    if "://" in host:
        return host.rstrip("/")
    if host.startswith("/"):
        return host
    return f"{scheme}://{host}" if scheme else host


def init_target(
    name: str,
    url: str,
    *,
    hosts: list[str] | None = None,
    excludes: list[str] | None = None,
    program: str | None = None,
    rules_url: str | None = None,
    variant: str = "bugbounty",
    accounts: list[str] | None = None,
    max_rps: float = 2.0,
    max_requests: int = 2000,
    allow_private: bool = False,
    allowed_methods: list[str] | None = None,
    rules_checked_at: str | None = None,
    lab_note: str | None = None,
    force: bool = False,
) -> Path:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SystemExit("--url must be an absolute http(s) URL, e.g. https://app.example.com/")
    name = slugify(name)
    tdir = targets_dir() / name
    if tdir.exists() and not force:
        raise SystemExit(f"Target '{name}' already exists at {tdir} (use --force to overwrite templates).")
    tdir.mkdir(parents=True, exist_ok=True)
    for d in SUB_DIRS:
        (tdir / d).mkdir(parents=True, exist_ok=True)

    port = f":{parsed.port}" if parsed.port else ""
    origin_pattern = f"{parsed.scheme}://{parsed.hostname}{port}"
    in_scope = [url.rstrip("/") if parsed.path not in ("", "/") else origin_pattern]
    if parsed.path not in ("", "/"):
        # Scope the whole host as well, since apps commonly use root-relative API paths.
        in_scope.append(origin_pattern)
    for h in hosts or []:
        p = normalize_host_pattern(h, parsed.scheme)
        if p not in in_scope:
            in_scope.append(p)
    if variant == "blackbox-arena":
        # BB Arena: only your private instance and any host explicitly listed on its card.
        scope_note = (
            "Attack only your own private instance at the addresses shown for it. Never target the CTF site, "
            "scoreboard, other players' instances, or servers behind them. No denial of service."
        )
        if not rules_url:
            rules_url = "https://ctf.blackboxarena.ai/rules"
        if not lab_note:
            lab_note = "BB Arena CTF lab: 4 flags per lab earned in order, instance 90 min (extend up to 4h), 12 instance-hours/day."
    else:
        scope_note = (
            "Only test assets explicitly listed in in_scope. Check the official program rules before starting and "
            "record the date checked. Do not run DoS, brute force, or delete/alter real user data."
        )
    methods = allowed_methods or DEFAULT_METHODS
    scope = {
        "target": name,
        "variant": variant,
        "program": program or ("Local lab / CTF" if variant == "blackbox-arena" else "TODO: program name"),
        "rules_url": rules_url or "TODO: official scope/rules URL or saved document",
        "rules_checked_at": rules_checked_at or date.today().isoformat(),
        "start_url": url,
        "in_scope": in_scope,
        "out_of_scope": excludes or [],
        "allowed_methods": [m.upper() for m in methods],
        "max_rps": max_rps,
        "max_requests": max_requests,
        "timeout": 15,
        "max_redirects": 5,
        "verify_tls": True,
        "allow_private_ips": allow_private,
        "user_agent": "hackbot/1.0 (authorized security testing; contact: TODO)",
        "flag_regex": r"BBCTF\{[^}\s]{2,200}\}" if variant == "blackbox-arena" else r"(?i)(?:BBCTF|flag|ctf)\{[^}\s]{4,200}\}",
        "accounts": accounts or [],
        "scope_note": scope_note,
        "automation_rules": (
            "Respect max_rps and max_requests. No brute force, no denial of service, no destructive actions unless "
            "explicitly allowed by program rules. Stop and ask the human when a test could affect real users."
        ),
        "evidence_policy": "Operation IDs (op_###) are assigned per request/tool run. Raw requests/responses stay under evidence/raw (gitignored).",
        "created_at": utc_now(),
    }
    write_json(tdir / "scope.json", scope)
    host_display = ", ".join(in_scope)
    account_lines = "\n".join(f"- `{a}`" for a in (accounts or [])) or "- TODO: account/role labels (never store passwords/cookies here)"
    values = {
        "TARGET_NAME": name,
        "START_URL": url,
        "PROGRAM": scope["program"],
        "RULES_URL": scope["rules_url"],
        "RULES_CHECKED_AT": scope["rules_checked_at"],
        "SCOPE_PATTERNS": host_display,
        "EXCLUSIONS": ", ".join(excludes or []) or "none recorded — add explicit exclusions from the program rules",
        "VARIANT": variant,
        "SCOPE_NOTE": scope_note,
        "AUTOMATION_RULES": scope["automation_rules"],
        "ACCOUNTS": account_lines,
        "FLAG_REGEX": scope["flag_regex"],
        "DATE": date.today().isoformat(),
        "MAX_RPS": str(max_rps),
        "MAX_REQUESTS": str(max_requests),
    }
    for tmpl_name, out_name in [
        ("CLAUDE.md", "CLAUDE.md"),
        ("AGENTS.md", "AGENTS.md"),
        ("APPLICATION.md", "APPLICATION.md"),
        ("NOTES.md", "NOTES.md"),
        ("sessions-INDEX.md", "sessions/INDEX.md"),
        ("NOTE-TEMPLATE.md", "evidence/NOTE-TEMPLATE.md"),
    ]:
        (tdir / out_name).write_text(_render_template(tmpl_name, values), encoding="utf-8")
    if not (tdir / "hypotheses.json").exists():
        write_json(tdir / "hypotheses.json", [])
    if not (tdir / "findings" / "index.json").exists():
        write_json(tdir / "findings" / "index.json", {"findings": []})
    if not (tdir / "state.json").exists():
        write_json(tdir / "state.json", {
            "target": name,
            "created_at": utc_now(),
            "phase": "init",
            "counters": {},
            "history": [],
            "budget": {"max_iterations": 6, "time_limit_minutes": 90},
        })
    set_current_target(name)
    return tdir


def load_scope(target: str | None = None) -> tuple[Path, dict]:
    from .config import target_dir

    tdir = target_dir(target)
    scope = read_json(tdir / "scope.json")
    if not scope:
        raise SystemExit(f"scope.json missing in {tdir}")
    return tdir, scope


def list_targets() -> list[dict]:
    out = []
    base = targets_dir()
    for d in sorted(base.iterdir()):
        if not d.is_dir() or d.name.startswith(".") or d.name == "_template":
            continue
        scope = read_json(d / "scope.json", {}) or {}
        flags = read_json(d / "findings" / "flags.json", []) or []
        state = read_json(d / "state.json", {}) or {}
        out.append({
            "name": d.name,
            "variant": scope.get("variant", ""),
            "start_url": scope.get("start_url", ""),
            "phase": state.get("phase", ""),
            "requests": int(state.get("counters", {}).get("requests", 0)),
            "flags": len(flags),
            "updated_at": state.get("updated_at", ""),
        })
    return out
