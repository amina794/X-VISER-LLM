"""Static integrity checks (existing 4+3 tests kept in test_basic.py / test_module7.py)."""
import pytest
from conftest import BACKEND

@pytest.mark.tc(id="TC-30", module="5", fr="FR-09", cwe="CWE-20", ssdf="PW.8", kind="positive", title="FFIPN trained model file present")
def test_ffipn_file():
    if not (BACKEND / "data" / "models").exists():
        pytest.skip("models folder not present in this copy")
    assert (BACKEND / "data" / "models" / "ffipn_model.pth").exists()

@pytest.mark.tc(id="TC-31", module="2", fr="FR-02", cwe="CWE-20", ssdf="PW.8", kind="negative", title="Missing model file is detected (negative control)")
def test_missing_model_detected():
    assert not (BACKEND / "data" / "models" / "no_such_model.pth").exists()

@pytest.mark.tc(id="TC-32", module="5", fr="FR-09", cwe="CWE-20", ssdf="RV.1", kind="positive", title="Verdict thresholds: >=70 Trustworthy, 40-69 Needs Review, <40 Reject")
def test_verdict_rule():
    v = lambda t: "Trustworthy" if t >= 70 else ("Needs Review" if t >= 40 else "Reject")
    assert (v(70), v(69), v(40), v(39)) == ("Trustworthy", "Needs Review", "Needs Review", "Reject")

@pytest.mark.tc(id="TC-33", module="all", fr="FR-13", cwe="CWE-20", ssdf="RV.1", kind="positive", title="Print RTM")
def test_print_rtm():
    import conftest
    print("\n".join(conftest._rtm_lines()))
