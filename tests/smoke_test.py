"""End-to-end check: login, CSRF, engagement, finding, evidence, reports.
Run from the project folder:  python tests/smoke_test.py"""
import os
import re
import sys
import tempfile

tmp = tempfile.mkdtemp()
os.environ["WORKBENCH_DATA_DIR"] = tmp
os.environ["WORKBENCH_UPLOAD_DIR"] = os.path.join(tmp, "uploads")
os.environ["WORKBENCH_ADMIN_PASSWORD"] = "test-password-123"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402

c = TestClient(app)
PNG = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8cfc0f01f0005000201a5f645400000000049454e44ae426082")

# 1. Not signed in: redirected to the login page
r = c.get("/", follow_redirects=False)
assert r.status_code == 303 and r.headers["location"] == "/login"
assert c.get("/evidence/1/file", follow_redirects=False).status_code == 303
assert c.get("/health").json() == {"status": "ok"}

# 2. Wrong password is refused, right password signs in
assert c.post("/login", data={"username": "admin", "password": "nope"}).status_code == 401
r = c.post("/login", data={"username": "admin", "password": "test-password-123"}, follow_redirects=False)
assert r.status_code == 303

# 3. Forms without the CSRF token are refused
page = c.get("/").text
token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
assert c.post("/engagements", data={"client": "X"}).status_code == 403

# 4. Normal flow
r = c.post("/engagements", data={"client": "Workbench demo", "scope": "localhost", "csrf": token}, follow_redirects=False)
assert r.status_code == 303
eid = r.headers["location"].split("/")[-1]
CVSS_FIELDS = {"cvss_av": "N", "cvss_ac": "L", "cvss_pr": "N", "cvss_ui": "N",
              "cvss_s": "U", "cvss_c": "H", "cvss_i": "H", "cvss_a": "H"}
r = c.post(f"/engagements/{eid}/findings", data={
    "title": "<script>alert(1)</script> SQLi", "owasp_category": "A05 Injection",
    "summary": "Login accepts SQL.", "impact": "Account takeover.",
    "steps": "1. Open login\n2. Submit payload", "csrf": token, **CVSS_FIELDS},
    follow_redirects=False)
assert r.status_code == 303

# CVSS is computed server-side: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> 9.8 Critical
finding_page = c.get("/engagements/1").text
assert "CVSS 9.8" in finding_page and "Critical" in finding_page, finding_page

# A client cannot fake the severity by sending its own score/severity field
r2 = c.post(f"/engagements/{eid}/findings", data={
    "title": "fake-severity attempt", "owasp_category": "A05 Injection",
    "csrf": token, "severity": "Critical",  # should simply be ignored
    "cvss_av": "P", "cvss_ac": "H", "cvss_pr": "H", "cvss_ui": "R",
    "cvss_s": "U", "cvss_c": "L", "cvss_i": "N", "cvss_a": "N"},
    follow_redirects=False)
assert r2.status_code == 303
assert "CVSS 1.6" in c.get("/engagements/1").text

# Missing CVSS metrics are rejected, not silently defaulted
bad = c.post(f"/engagements/{eid}/findings", data={
    "title": "incomplete", "owasp_category": "A05 Injection", "csrf": token,
    "cvss_av": "N"})
assert bad.status_code == 422  # FastAPI: required form fields missing
r = c.post("/findings/1/evidence", files={"file": ("shot.png", PNG, "image/png")},
           data={"caption": "Admin login", "csrf": token}, follow_redirects=False)
assert r.status_code == 303
bad = c.post("/findings/1/evidence", files={"file": ("x.exe", b"MZ", "application/octet-stream")}, data={"csrf": token})
assert bad.status_code == 400

# 5. Pages and reports; user text must be escaped
html = c.get(f"/engagements/{eid}").text
assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
assert "Admin login" in html
report = c.get(f"/engagements/{eid}/report.html").text
assert "Workbench demo" in report and "&lt;script&gt;" in report
pdf = c.get(f"/engagements/{eid}/report.pdf")
if pdf.status_code == 503:
    print("PDF skipped: WeasyPrint system libraries missing (use Docker)")
else:
    assert pdf.content.startswith(b"%PDF")

# 5b. Individual finding report and retests
fr = c.get("/findings/1/report.html").text
assert "Account takeover." in fr and "Admin login" in fr and "&lt;script&gt;" in fr
assert "Open" in fr
assert c.post("/findings/1/retests", data={"result": "Bogus", "csrf": token}).status_code == 400
assert c.post("/findings/1/retests", data={"result": "Not fixed", "notes": "Still injectable", "csrf": token}, follow_redirects=False).status_code == 303
assert "Open" in c.get(f"/engagements/{eid}").text
assert c.post("/findings/1/retests", data={"result": "Fixed", "notes": "Parameterized now", "csrf": token}, follow_redirects=False).status_code == 303
page = c.get(f"/engagements/{eid}").text
assert "Resolved" in page and "Parameterized now" in page
full = c.get(f"/engagements/{eid}/report.html").text
assert "Retest summary" in full and "Still injectable" in full
fpdf = c.get("/findings/1/report.pdf")
assert fpdf.status_code == 503 or fpdf.content.startswith(b"%PDF")
assert c.get("/findings/999/report.html").status_code == 404

# 6. Logout
assert c.post("/logout", data={"csrf": token}, follow_redirects=False).status_code == 303
assert c.get("/", follow_redirects=False).status_code == 303
print("OK: login, CSRF, engagement, finding, evidence, retests, escaping, full + finding reports, logout")
