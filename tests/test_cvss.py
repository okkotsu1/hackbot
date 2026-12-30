import pytest

from hackbot.vuln import cvss


@pytest.mark.parametrize(
    "vector,score,sev",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "low"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2, "high"),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5, "high"),
    ],
)
def test_known_base_vectors(vector, score, sev):
    r = cvss.score_vector(vector)
    assert r.base_score == score
    assert r.base_severity == sev


def test_roundup_matches_first_examples():
    assert cvss.roundup(4.02) == 4.1
    assert cvss.roundup(4.0) == 4.0
    assert cvss.roundup(4.00001) == 4.1


def test_scope_changed_pr_weights_differ():
    changed = cvss.score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N")
    unchanged = cvss.score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
    assert changed.exploitability > unchanged.exploitability
    assert changed.scope_changed and not unchanged.scope_changed


def test_temporal_metrics():
    r = cvss.score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C")
    assert r.base_score == 9.8
    # 9.8 * 0.94 * 0.95 * 1.0 = 8.7514 -> roundup 8.8
    assert r.temporal_score == 8.8
    assert r.temporal_severity == "high"


def test_invalid_vectors_raise():
    for bad in [
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:Z",
    ]:
        with pytest.raises(ValueError):
            cvss.score_vector(bad)


def test_severity_bands():
    assert cvss.severity(0.0) == "none"
    assert cvss.severity(0.1) == "low"
    assert cvss.severity(3.9) == "low"
    assert cvss.severity(4.0) == "medium"
    assert cvss.severity(6.9) == "medium"
    assert cvss.severity(7.0) == "high"
    assert cvss.severity(8.9) == "high"
    assert cvss.severity(9.0) == "critical"
