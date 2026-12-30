"""CVSS v3.1 base + temporal calculator (FIRST specification).

Vector format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
Optional temporal metrics: E:X/RL:X/RC:X
"""
from __future__ import annotations

import math
from dataclasses import dataclass

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
SCOPE = {"U", "C"}
E = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.96, "H": 1.0}
RL = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
RC = {"X": 1.0, "U": 0.92, "R": 0.96, "C": 1.0}

BASE_METRICS = {"AV": set(AV), "AC": set(AC), "PR": set(PR_UNCHANGED), "UI": set(UI), "S": SCOPE,
                "C": set(CIA), "I": set(CIA), "A": set(CIA)}
TEMPORAL_METRICS = {"E": set(E), "RL": set(RL), "RC": set(RC)}
METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A", "E", "RL", "RC"]


def roundup(value: float) -> float:
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity(score: float) -> str:
    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def parse_vector(vector: str) -> dict[str, str]:
    vector = vector.strip()
    if not vector.upper().startswith("CVSS:3.1/") and not vector.upper().startswith("CVSS:3.0/"):
        raise ValueError("vector must start with CVSS:3.1/ (or CVSS:3.0/)")
    parts = vector.split("/")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"malformed metric '{part}'")
        k, v = part.split(":", 1)
        k, v = k.upper(), v.upper()
        if k in metrics:
            raise ValueError(f"duplicate metric {k}")
        if k in BASE_METRICS:
            if v not in BASE_METRICS[k]:
                raise ValueError(f"invalid value {v} for {k}")
        elif k in TEMPORAL_METRICS:
            if v not in TEMPORAL_METRICS[k]:
                raise ValueError(f"invalid value {v} for {k}")
        else:
            raise ValueError(f"unknown metric {k}")
        metrics[k] = v
    missing = [m for m in ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] if m not in metrics]
    if missing:
        raise ValueError("missing required base metrics: " + ", ".join(missing))
    return metrics


def format_vector(metrics: dict[str, str]) -> str:
    vector = "CVSS:3.1/" + "/".join(f"{m}:{metrics[m]}" for m in METRIC_ORDER if m in metrics)
    return vector


@dataclass
class ScoreResult:
    vector: str
    base_score: float
    base_severity: str
    temporal_score: float | None
    temporal_severity: str | None
    impact: float
    exploitability: float
    scope_changed: bool
    metrics: dict[str, str]

    def to_dict(self) -> dict:
        return {
            "vector": self.vector,
            "base_score": self.base_score,
            "base_severity": self.base_severity,
            "temporal_score": self.temporal_score,
            "temporal_severity": self.temporal_severity,
            "impact_subscore": round(self.impact, 4),
            "exploitability_subscore": round(self.exploitability, 4),
            "scope_changed": self.scope_changed,
            "metrics": self.metrics,
        }


def score_vector(vector: str) -> ScoreResult:
    metrics = parse_vector(vector)
    scope_changed = metrics["S"] == "C"
    iss = 1.0 - (1.0 - CIA[metrics["C"]]) * (1.0 - CIA[metrics["I"]]) * (1.0 - CIA[metrics["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    pr = (PR_CHANGED if scope_changed else PR_UNCHANGED)[metrics["PR"]]
    exploitability = 8.22 * AV[metrics["AV"]] * AC[metrics["AC"]] * pr * UI[metrics["UI"]]
    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = roundup(min(impact + exploitability, 10.0))
    temporal = None
    temporal_sev = None
    if any(k in metrics for k in ("E", "RL", "RC")):
        t = roundup(base * E[metrics.get("E", "X")] * RL[metrics.get("RL", "X")] * RC[metrics.get("RC", "X")])
        temporal = t
        temporal_sev = severity(t)
    return ScoreResult(
        vector=format_vector(metrics),
        base_score=base,
        base_severity=severity(base),
        temporal_score=temporal,
        temporal_severity=temporal_sev,
        impact=impact,
        exploitability=exploitability,
        scope_changed=scope_changed,
        metrics=metrics,
    )


METRIC_HELP = {
    "AV": "Attack Vector: N network, A adjacent, L local, P physical",
    "AC": "Attack Complexity: L low, H high",
    "PR": "Privileges Required: N none, L low, H high",
    "UI": "User Interaction: N none, R required",
    "S": "Scope: U unchanged, C changed",
    "C": "Confidentiality: H high, L low, N none",
    "I": "Integrity: H high, L low, N none",
    "A": "Availability: H high, L low, N none",
    "E": "Exploit Code Maturity: X not defined, U unproven, P proof-of-concept, F functional, H high",
    "RL": "Remediation Level: X not defined, O official fix, T temporary fix, W workaround, U unavailable",
    "RC": "Report Confidence: X not defined, U unknown, R reasonable, C confirmed",
}
