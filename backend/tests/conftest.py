"""X-VISER automated test harness (ISO/IEC/IEEE 29119 style).
Each test carries: id, module, FR, CWE, SSDF, kind (positive/negative) via @pytest.mark.tc(...).
Per run it writes: tests/reports/execution_log.txt and tests/reports/completion_report.txt
"""
import os, sys, time, datetime
from pathlib import Path
import pytest

os.environ.setdefault("XVISER_USE_MODEL", "0")
os.environ.setdefault("XVISER_USE_DEVIGN", "0")
BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND.parent))
REPORTS = Path(__file__).resolve().parent / "reports"
REPORTS.mkdir(exist_ok=True)
BASE = os.environ.get("XVISER_URL", "http://127.0.0.1:5000")

RESULTS = {}   # tc id -> dict
META = {}      # tc id -> dict


def pytest_configure(config):
    config.addinivalue_line("markers", "tc(id, module, fr, cwe, ssdf, kind, title): test-case metadata for the RTM")


def pytest_collection_modifyitems(items):
    for it in items:
        m = it.get_closest_marker("tc")
        if m:
            a = m.kwargs
            META[a["id"]] = dict(a, node=it.nodeid)
            it.user_properties.append(("tc_id", a["id"]))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    out = yield
    rep = out.get_result()
    m = item.get_closest_marker("tc")
    if not m:
        return
    tid = m.kwargs["id"]
    if rep.when == "call" or (rep.when == "setup" and rep.skipped):
        RESULTS[tid] = dict(outcome=rep.outcome.upper() if not rep.skipped else "SKIPPED",
                            dur=rep.duration, msg=str(rep.longrepr)[:300] if rep.failed else "")


def _last_results():
    out = {}
    f = REPORTS / "execution_log.txt"
    if f.exists():
        for ln in f.read_text(encoding="utf-8").splitlines():
            if "->" in ln and ln.startswith("TC-"):
                out[ln.split()[0]] = ln.split("->")[1].split()[0]
    return out


def _rtm_lines():
    last = _last_results()
    rows = sorted(META.values(), key=lambda r: r["id"])
    hdr = f"{'TC':7}{'Mod':5}{'FR':8}{'CWE':10}{'SSDF':8}{'Type':10}{'Result':9}Title"
    lines = [hdr, "-" * 100]
    for r in rows:
        res = RESULTS.get(r["id"], {}).get("outcome") or last.get(r["id"], "NOT RUN")
        lines.append(f"{r['id']:7}{r['module']:5}{r['fr']:8}{r['cwe']:10}{r['ssdf']:8}{r['kind']:10}{res:9}{r['title']}")
    return lines


def pytest_sessionfinish(session, exitstatus):
    if not META or len(RESULTS) < 5:
        return  # partial run (e.g. -k print_rtm): keep the last full-run reports
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = sorted(META.values(), key=lambda r: r["id"])
    ran = [r for r in rows if r["id"] in RESULTS]
    cnt = lambda o: sum(1 for r in ran if RESULTS[r["id"]]["outcome"] == o)
    passed, failed, skipped = cnt("PASSED"), cnt("FAILED"), cnt("SKIPPED")
    pos = sum(1 for r in rows if r["kind"] == "positive")
    neg = sum(1 for r in rows if r["kind"] == "negative")
    log = [f"X-VISER Execution Log  |  {now}", "=" * 100]
    for r in rows:
        x = RESULTS.get(r["id"], {})
        log.append(f"{r['id']} [{r['kind']}] M{r['module']} {r['fr']} {r['cwe']} {r['ssdf']} -> "
                   f"{x.get('outcome','NOT RUN')} ({x.get('dur',0):.2f}s) {x.get('msg','')}")
    (REPORTS / "execution_log.txt").write_text("\n".join(log), encoding="utf-8")
    rep = [f"X-VISER Test Completion Report  |  {now}", "=" * 100,
           "Standard : ISO/IEC/IEEE 29119 (test documentation); NIST SSDF SP 800-218 (PW.7, PW.8, RV.1, RV.2)",
           f"Total test cases : {len(rows)}  (positive {pos}, negative {neg})",
           f"Executed         : {len(ran)}",
           f"Passed           : {passed}", f"Failed           : {failed}", f"Skipped          : {skipped}",
           f"Pass rate (of executed non-skipped): {100*passed/max(1,passed+failed):.1f}%",
           "", "Requirements Traceability Matrix", "-" * 100] + _rtm_lines()
    (REPORTS / "completion_report.txt").write_text("\n".join(rep), encoding="utf-8")


@pytest.fixture(scope="session")
def api():
    import requests
    try:
        requests.get(BASE + "/api/health", timeout=3)
    except Exception:
        pytest.skip("backend not running on " + BASE)
    s = requests.Session()
    s.base = BASE
    return s


@pytest.fixture(scope="session")
def auth_headers(api):
    import uuid
    email = f"tc_{uuid.uuid4().hex[:8]}@example.com"
    pw = "Str0ng!Pass#2026"
    r = api.post(BASE + "/api/auth/register", json={"fullName": "Test Case User", "email": email, "password": pw})
    r = api.post(BASE + "/api/auth/login", json={"email": email, "password": pw})
    if r.status_code != 200 or "access_token" not in r.json():
        pytest.skip("could not obtain token: %s %s" % (r.status_code, r.text[:100]))
    return {"Authorization": "Bearer " + r.json()["access_token"]}
