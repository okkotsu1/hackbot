from copy import deepcopy

from hackbot.vuln.validator import evaluate_finding


def good_finding():
    return {
        "id": "f_001",
        "title": "Reflected XSS in q",
        "evidence": ["op_001", "op_002", "op_003"],
        "checks": [
            {"name": "reflected_raw", "expected": "raw in html_text", "observed": "raw in html_text", "passed": True, "evidence_ops": ["op_001"]},
            {"name": "executes", "expected": "dialog fires", "observed": "dialog fired", "passed": True, "evidence_ops": ["op_002"]},
        ],
        "controls": [
            {"name": "encoded_marker_inert", "expected": "no execution", "observed": "no execution", "passed": True, "evidence_ops": ["op_003"]},
        ],
        "trials": {"attempted": 2, "consistent": 2},
    }


def test_confirmed_when_all_rules_pass():
    r = evaluate_finding(good_finding())
    assert r["verdict"] == "confirmed"
    assert r["reasons"] == []


def test_failed_required_check_rejects():
    f = good_finding()
    f["checks"][1]["passed"] = False
    r = evaluate_finding(f)
    assert r["verdict"] == "rejected"
    assert any("required check failed" in x for x in r["reasons"])


def test_failed_control_rejects_even_if_checks_pass():
    f = good_finding()
    f["controls"][0]["passed"] = False
    r = evaluate_finding(f)
    assert r["verdict"] == "rejected"
    assert any("control failed" in x for x in r["reasons"])


def test_unevaluated_required_check_is_inconclusive():
    f = good_finding()
    f["checks"][0]["passed"] = None
    r = evaluate_finding(f)
    assert r["verdict"] == "inconclusive"
    assert r["required_actions"]


def test_missing_controls_inconclusive_by_default():
    f = good_finding()
    f["controls"] = []
    assert evaluate_finding(f)["verdict"] == "inconclusive"
    assert evaluate_finding(f, require_control=False)["verdict"] == "confirmed"


def test_missing_trials_or_too_few_or_inconsistent_inconclusive():
    for trials in [None, {"attempted": 1, "consistent": 1}, {"attempted": 2, "consistent": 1}, {"attempted": 3, "consistent": 2}]:
        f = good_finding()
        if trials is None:
            f.pop("trials")
        else:
            f["trials"] = trials
        r = evaluate_finding(f)
        assert r["verdict"] == "inconclusive", trials


def test_optional_check_failure_only_warns():
    f = good_finding()
    f["checks"].append({"name": "nice_to_have", "passed": False, "required": False})
    r = evaluate_finding(f)
    assert r["verdict"] == "confirmed"
    assert any("optional check failed" in w for w in r["warnings"])


def test_no_checks_inconclusive():
    f = good_finding()
    f["checks"] = []
    assert evaluate_finding(f)["verdict"] == "inconclusive"


def test_evidence_required_and_must_exist():
    f = good_finding()
    f.pop("evidence")
    f["checks"] = [{"name": "c", "passed": True}]
    f["controls"] = [{"name": "ctrl", "passed": True}]
    assert evaluate_finding(f)["verdict"] == "inconclusive"
    f["evidence"] = ["op_001"]
    assert evaluate_finding(f, evidence_exists=lambda op: op == "op_001")["verdict"] == "confirmed"
    r = evaluate_finding(f, evidence_exists=lambda op: False)
    assert r["verdict"] == "inconclusive"
    assert any("not found in ledger" in x for x in r["reasons"])


def test_noise_and_blockers_inconclusive():
    f = good_finding()
    f["noise"] = True
    assert evaluate_finding(f)["verdict"] == "inconclusive"
    f = good_finding()
    f["blockers"] = ["browser not available"]
    r = evaluate_finding(f)
    assert r["verdict"] == "inconclusive"
    assert any("blocker" in x for x in r["reasons"])


def test_missing_per_check_evidence_warns():
    f = good_finding()
    for c in f["checks"]:
        c.pop("evidence_ops")
    r = evaluate_finding(f)
    assert r["verdict"] == "confirmed"
    assert any("without their own evidence_ops" in w for w in r["warnings"])
