import pytest

from app.core.compare import compare_findings, occurrence_keys
from app.core.scoring import compute_score, grade_for
from app.db.models import Finding


def sc(*sevs, lines=1000, conf=None):
    return compute_score([(s, conf) for s in sevs], lines)


# ------------------------------------------------------------------ scoring
def test_no_findings_is_perfect():
    assert compute_score([], 0) == 100 and compute_score([], 50_000) == 100


def test_weights_small_repo():
    # 1 KLOC -> normalizer 1. MEDIUM=2, LOW=0.5, HIGH=5, CRITICAL=10
    assert sc("MEDIUM") == 98
    assert sc("LOW", "LOW") == 99
    assert sc("HIGH") == 89                     # 95 but capped at 89 by the HIGH ceiling
    assert sc("MEDIUM", "MEDIUM", "MEDIUM") == 94
    assert sc("CRITICAL") == 79                 # 90 but capped at 79


def test_severity_ceilings_apply_regardless_of_repo_size():
    assert sc("CRITICAL", lines=10_000_000) == 79
    assert sc("HIGH", lines=10_000_000) == 89
    assert sc("MEDIUM", lines=10_000_000) == 100  # tiny penalty, no ceiling for MEDIUM


def test_floor_at_zero_and_monotonic():
    assert sc(*["CRITICAL"] * 50) == 0
    scores = [sc(*["MEDIUM"] * n) for n in range(0, 60, 5)]
    assert scores == sorted(scores, reverse=True)


def test_larger_codebase_is_penalised_less_for_same_findings():
    findings = ["MEDIUM"] * 20
    small, big = sc(*findings, lines=1_000), sc(*findings, lines=100_000)
    assert big > small
    assert sc(*findings, lines=1_000_000) == sc(*findings, lines=100_000)  # normalizer capped at 10 KLOC^0.5


def test_low_confidence_counts_half():
    assert sc("MEDIUM", "MEDIUM", conf="LOW") == 98
    assert sc("MEDIUM", "MEDIUM", conf="HIGH") == 96


def test_unknown_severity_ignored_and_bounds():
    assert compute_score([("WHATEVER", None), ("INFO", None)], 100) == 100
    assert 0 <= compute_score([("CRITICAL", None)] * 1000, 1) <= 100


@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"), (65, "C"),
                                         (64, "D"), (50, "D"), (49, "F"), (0, "F"), (None, None)])
def test_grades(score, grade):
    assert grade_for(score) == grade


# ------------------------------------------------------------------ comparison
_id = iter(range(1, 10_000))


def F(fp, file="a.py", line=1, rank=3):
    return Finding(id=next(_id), fingerprint=fp, file=file, line=line, severity_rank=rank, severity="HIGH",
                   tool="bandit", rule_id="r", scan_id=1)


def test_compare_new_fixed_unchanged():
    base = [F("aaa", line=5), F("bbb", line=9), F("ccc", line=12)]
    target = [F("aaa", line=40), F("ccc", line=12), F("ddd", line=1)]   # 'aaa' merely moved
    c = compare_findings(base, target)
    assert [f.fingerprint for f in c.new] == ["ddd"]
    assert [f.fingerprint for f in c.fixed] == ["bbb"]
    assert sorted(f.fingerprint for f in c.unchanged) == ["aaa", "ccc"]


def test_compare_identical_scans_and_empty():
    same = [F("a"), F("b")]
    c = compare_findings(same, [F("a"), F("b")])
    assert not c.new and not c.fixed and len(c.unchanged) == 2
    c = compare_findings([], [F("a")])
    assert len(c.new) == 1 and not c.fixed
    c = compare_findings([F("a")], [])
    assert len(c.fixed) == 1 and not c.new


def test_duplicate_fingerprints_use_occurrence_index():
    # Same vulnerable line copy-pasted 3 times in one file; one copy removed -> exactly 1 fixed.
    base = [F("dup", line=1), F("dup", line=10), F("dup", line=20)]
    target = [F("dup", line=1), F("dup", line=10)]
    c = compare_findings(base, target)
    assert len(c.fixed) == 1 and len(c.unchanged) == 2 and not c.new
    # ...and one added -> exactly 1 new
    c = compare_findings(target, base)
    assert len(c.new) == 1 and not c.fixed
    assert sorted(occurrence_keys(base)) == ["dup#0", "dup#1", "dup#2"]


def test_compare_sorts_worst_first():
    target = [F("x1", rank=1, file="z.py"), F("x2", rank=4, file="b.py"), F("x3", rank=4, file="a.py")]
    c = compare_findings([], target)
    assert [f.fingerprint for f in c.new] == ["x3", "x2", "x1"]
