"""File-level validation workflow: candidate -> validator verdict -> findings index."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .config import read_json, utc_now, write_json
from .evidence import EvidenceStore
from .vuln import cvss as cvss_mod
from .vuln.validator import evaluate_finding


def _findings_index(target_dir: Path) -> tuple[Path, dict]:
    p = target_dir / "findings" / "index.json"
    data = read_json(p, {"findings": []}) or {"findings": []}
    data.setdefault("findings", [])
    return p, data


def validate_file(
    target_dir: Path,
    finding_file: Path,
    *,
    save: bool = True,
    min_trials: int = 2,
    require_control: bool = True,
    record: bool = True,
) -> dict:
    target_dir = Path(target_dir)
    finding_file = Path(finding_file)
    if not finding_file.is_absolute():
        # allow path relative to target dir or cwd
        if (target_dir / finding_file).exists():
            finding_file = target_dir / finding_file
    if not finding_file.exists():
        raise SystemExit(f"Finding file not found: {finding_file}")
    finding = json.loads(finding_file.read_text(encoding="utf-8"))
    if not isinstance(finding, dict):
        raise SystemExit("Finding file must contain a JSON object")
    store = EvidenceStore(target_dir)
    result = evaluate_finding(
        finding,
        min_trials=min_trials,
        require_control=require_control,
        evidence_exists=store.exists,
    )
    fid = str(finding.get("id") or finding_file.stem)
    result["validated_at"] = utc_now()
    result["source_file"] = str(finding_file)
    # CVSS check
    vec = finding.get("cvss")
    if vec and isinstance(vec, str):
        try:
            sc = cvss_mod.score_vector(vec)
            result["cvss"] = sc.to_dict()
            if result["verdict"] == "confirmed":
                # keep only base score sanity; score is deterministic from vector
                pass
        except Exception as exc:
            result["warnings"] = result.get("warnings", []) + [f"cvss vector invalid: {exc}"]
            if result["verdict"] == "confirmed":
                result["verdict"] = "inconclusive"
                result["reasons"].append(f"inconclusive: cvss vector invalid ({exc})")
                result["required_actions"].append("fix or remove the cvss vector")
    else:
        if result["verdict"] == "confirmed":
            result["warnings"] = result.get("warnings", []) + ["confirmed finding has no cvss vector"]

    val_dir = target_dir / "findings" / "validation"
    val_dir.mkdir(parents=True, exist_ok=True)
    write_json(val_dir / f"{fid}.json", result)

    if save and result["verdict"] == "confirmed":
        final = dict(finding)
        final["validated_at"] = result["validated_at"]
        final["validation"] = {
            "verdict": "confirmed",
            "summary": result.get("summary"),
            "reasons": result.get("reasons", []),
            "warnings": result.get("warnings", []),
        }
        if "cvss" in result:
            final["cvss_score"] = result["cvss"]["base_score"]
            final["cvss_severity"] = result["cvss"]["base_severity"]
        write_json(target_dir / "findings" / f"{fid}.json", final)
        idx_path, idx = _findings_index(target_dir)
        idx["findings"] = [f for f in idx["findings"] if f.get("id") != fid]
        idx["findings"].append({
            "id": fid,
            "title": finding.get("title", ""),
            "class": finding.get("class", ""),
            "severity": final.get("cvss_severity", ""),
            "cvss_score": final.get("cvss_score"),
            "file": f"findings/{fid}.json",
            "validated_at": result["validated_at"],
        })
        idx["updated_at"] = utc_now()
        write_json(idx_path, idx)
        hid = finding.get("hypothesis_id")
        if hid:
            from .hypotheses import update_hypothesis

            try:
                update_hypothesis(target_dir, hid, status="confirmed", finding_id=fid,
                                  note=f"Validated as confirmed finding {fid}")
            except SystemExit:
                pass
        # keep a copy of the validated candidate for traceability
        cand = target_dir / "findings" / "candidates" / f"{fid}.json"
        if cand.exists() and cand.resolve() != finding_file.resolve():
            shutil.copyfile(cand, val_dir / f"{fid}.candidate.json")
    if record:
        store.record_tool(
            f"validate:{fid}",
            f"validator verdict={result['verdict']} for {fid}",
            data={"verdict": result["verdict"], "reasons": result.get("reasons", [])[:10],
                  "summary": result.get("summary", {})},
            artifacts=[f"findings/validation/{fid}.json"],
            tags=["validate", result["verdict"]],
        )
    return result


def validate_candidates(target_dir: Path, *, save: bool = True) -> list[dict]:
    target_dir = Path(target_dir)
    cand_dir = target_dir / "findings" / "candidates"
    out = []
    if not cand_dir.exists():
        return out
    for p in sorted(cand_dir.glob("*.json")):
        if p.name.startswith("_"):
            continue
        try:
            out.append(validate_file(target_dir, p, save=save))
        except Exception as exc:
            out.append({"source_file": str(p), "verdict": "inconclusive", "reasons": [f"could not validate: {exc}"],
                        "required_actions": ["fix candidate JSON"], "warnings": []})
    return out


def list_confirmed(target_dir: Path) -> list[dict]:
    _, idx = _findings_index(target_dir)
    out = []
    for meta in idx.get("findings", []):
        p = target_dir / meta.get("file", "")
        if p.exists():
            data = read_json(p, {}) or {}
            data.setdefault("id", meta.get("id"))
            out.append(data)
    return out
