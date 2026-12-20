import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from module7.service import juliet_metrics, klee_validation, patch_stats


def test_juliet_metrics_match_report():
    m = juliet_metrics()
    assert m["n_test"] == 400
    assert abs(m["auc_test"] - 0.904) < 0.005
    assert abs(m["f1"] - 0.715) < 0.005


def test_patch_stats_counts():
    s = patch_stats()
    assert s["records"] == 123
    assert sum(s["verdicts"].values()) == 123


def test_klee_counts():
    k = klee_validation()
    if not k.get("available"):
        pytest.skip("KLEE results file missing")
    assert k["total"] == 18
    assert sum(k["status"].values()) == 18
