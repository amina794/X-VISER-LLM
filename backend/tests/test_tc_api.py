"""Live API tests against the running backend (skipped automatically if it is not running)."""
import io, uuid, pytest, requests
from conftest import BASE

def tc(**k): return pytest.mark.tc(**k)

@tc(id="TC-01", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="positive", title="Health endpoint reports backend running")
def test_health(api):
    assert api.get(BASE + "/api/health").status_code == 200

@tc(id="TC-02", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="positive", title="Register new user returns 201")
def test_register(api):
    r = api.post(BASE + "/api/auth/register", json={"fullName": "Tc Register", "email": f"r_{uuid.uuid4().hex[:8]}@example.com", "password": "Str0ng!Pass"})
    assert r.status_code == 201

@tc(id="TC-03", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Duplicate registration returns 409")
def test_register_dup(api):
    body = {"fullName": "Tc Dup", "email": f"d_{uuid.uuid4().hex[:8]}@example.com", "password": "Str0ng!Pass"}
    assert api.post(BASE + "/api/auth/register", json=body).status_code == 201
    assert api.post(BASE + "/api/auth/register", json=body).status_code == 409

@tc(id="TC-04", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Weak password (no uppercase/digit) returns 422")
def test_register_weak(api):
    r = api.post(BASE + "/api/auth/register", json={"fullName": "Tc Weak", "email": f"w_{uuid.uuid4().hex[:8]}@example.com", "password": "weakpassword"})
    assert r.status_code == 422

@tc(id="TC-05", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="positive", title="Login with valid credentials returns token")
def test_login(auth_headers):
    assert auth_headers["Authorization"].startswith("Bearer ")

@tc(id="TC-06", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Login with wrong password returns 401")
def test_login_bad(api):
    r = api.post(BASE + "/api/auth/login", json={"email": "nobody@example.com", "password": "Wrong!Pass1"})
    assert r.status_code == 401

@tc(id="TC-07", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Protected endpoint without token is denied (401/403)")
def test_no_token(api):
    assert api.get(BASE + "/api/auth/me").status_code in (401, 403)

@tc(id="TC-08", module="API", fr="FR-01", cwe="CWE-20", ssdf="PW.7", kind="positive", title="Protected endpoint with token returns profile")
def test_me(api, auth_headers):
    assert api.get(BASE + "/api/auth/me", headers=auth_headers).status_code == 200

@tc(id="TC-09", module="2", fr="FR-02", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Upload of unsupported file type returns 400")
def test_m2_bad_ext(api, auth_headers):
    r = api.post(BASE + "/api/module2/detect", headers=auth_headers,
                 files={"file": ("evil.exe", io.BytesIO(b"MZ"), "application/octet-stream")},
                 data={"scan_mode": "fast", "job_id": "tc-bad"})
    assert r.status_code == 400

@tc(id="TC-10", module="2", fr="FR-02", cwe="CWE-120", ssdf="PW.7", kind="positive", title="Upload of C file is analysed and returns a result")
def test_m2_detect(api, auth_headers):
    code = b"#include <string.h>\nvoid f(char*s){ char b[8]; strcpy(b,s); }\n"
    r = api.post(BASE + "/api/module2/detect", headers=auth_headers,
                 files={"file": ("tc_sample.c", io.BytesIO(code), "text/x-c")},
                 data={"scan_mode": "fast", "job_id": "tc-ok"}, timeout=300)
    assert r.status_code == 200

@tc(id="TC-11", module="2", fr="FR-03", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Unknown scan id returns 404")
def test_m2_scan_404(api, auth_headers):
    assert api.get(BASE + "/api/module2/scans/does-not-exist", headers=auth_headers).status_code == 404

@tc(id="TC-12", module="3", fr="FR-04", cwe="CWE-20", ssdf="PW.8", kind="negative", title="Module 3 validate on unknown scan is rejected (4xx)")
def test_m3_unknown(api, auth_headers):
    r = api.post(BASE + "/api/module3/validate/does-not-exist/0", headers=auth_headers)
    assert 400 <= r.status_code < 500

@tc(id="TC-13", module="4", fr="FR-06", cwe="CWE-20", ssdf="PW.7", kind="negative", title="Module 4 generate on unknown scan is rejected (4xx)")
def test_m4_unknown(api, auth_headers):
    r = api.post(BASE + "/api/module4/generate/does-not-exist/0", headers=auth_headers)
    assert 400 <= r.status_code < 500

@tc(id="TC-14", module="6", fr="FR-11", cwe="CWE-20", ssdf="RV.1", kind="negative", title="Module 6 report for unknown scan returns 404")
def test_m6_404(api, auth_headers):
    assert api.get(BASE + "/api/module6/report/does-not-exist", headers=auth_headers).status_code == 404

@tc(id="TC-29", module="7", fr="FR-12", cwe="CWE-20", ssdf="RV.2", kind="positive", title="Module 7 evaluation summary is served")
def test_m7_summary(api, auth_headers):
    r = api.get(BASE + "/api/module7/summary", headers=auth_headers)
    assert r.status_code == 200 and r.json()
