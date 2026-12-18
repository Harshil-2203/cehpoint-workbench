import hashlib
import hmac
import os
import re
import secrets
import time
import uuid
from pathlib import Path

from fastapi import (APIRouter, Depends, FastAPI, File, Form, HTTPException,
                     Request, UploadFile)
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from .db import DATA_DIR, Base, SessionLocal, engine, get_db
from . import cvss
from . import docx_reports, export_import, importers
from .models import Draft, Engagement, Evidence, Finding, Retest, User
from .security import hash_password, verify_password

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = Path(os.environ.get("WORKBENCH_UPLOAD_DIR")
                  or BASE_DIR.parent / "uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_EXT = {".png", ".jpg", ".jpeg", ".txt"}
MAX_BYTES = 5 * 1024 * 1024

OWASP_2025 = [
    "A01 Broken Access Control", "A02 Security Misconfiguration",
    "A03 Software Supply Chain Failures", "A04 Cryptographic Failures",
    "A05 Injection", "A06 Insecure Design", "A07 Authentication Failures",
    "A08 Software or Data Integrity Failures",
    "A09 Security Logging and Alerting Failures",
    "A10 Mishandling of Exceptional Conditions",
]

RETEST_RESULTS = ("Fixed", "Partially fixed", "Not fixed")

# The sidebar filter on the engagement page buckets both real findings
# (severity: Critical/High/Medium/Low/Info) and drafts (risk: Critical/High/
# Medium/Low/Informational, or no risk at all for a Burp draft) into one
# consistent set of keys, so one filter works across both lists.
SEVERITY_BUCKETS = [
    ("critical", "Critical"), ("high", "High"), ("medium", "Medium"),
    ("low", "Low"), ("info", "Info"), ("none", "No risk"),
]


def _severity_bucket(value: str | None) -> str:
    if not value:
        return "none"
    v = value.strip().lower()
    return "info" if v == "informational" else v

# Higher number sorts first. ZAP risk text, Burp drafts (no risk -> ""), and
# anything unrecognized all fall back to -1 so they sort after real risks.
_DRAFT_RISK_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}

Base.metadata.create_all(engine)


def _add_missing_columns() -> None:
    """Small upgrade step: add columns introduced after a database was first created,
    so existing engagements survive an update."""
    wanted = {"findings": {
        "summary": "TEXT DEFAULT ''", "impact": "TEXT DEFAULT ''",
        "status": "VARCHAR(30) DEFAULT 'Open'", "reported_by": "VARCHAR(80) DEFAULT ''",
        "created_at": "DATETIME", "cvss_vector": "VARCHAR(80) DEFAULT ''",
        "cvss_score": "FLOAT"}}
    with engine.begin() as conn:
        for table, columns in wanted.items():
            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}
            for name, ddl in columns.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


_add_missing_columns()


def _load_secret_key() -> str:
    """Session signing key: generated once and kept in the data folder, never in code."""
    path = DATA_DIR / "secret.key"
    if not path.exists():
        path.write_text(secrets.token_hex(32))
    return path.read_text().strip()


def ensure_admin() -> None:
    """On first start, create the admin account. Password comes from the
    WORKBENCH_ADMIN_PASSWORD variable, or is generated and printed once."""
    with SessionLocal() as db:
        if db.query(User).count():
            return
        name = os.environ.get("WORKBENCH_ADMIN_USER") or "admin"
        given = os.environ.get("WORKBENCH_ADMIN_PASSWORD")
        password = given or secrets.token_urlsafe(12)
        db.add(User(username=name, password_hash=hash_password(password)))
        db.commit()
        if not given:
            print("\n=== FIRST RUN: admin account created ===\n"
                  f"    username: {name}\n    password: {password}\n"
                  "    (shown once; set WORKBENCH_ADMIN_PASSWORD to choose your own)\n",
                  flush=True)


ensure_admin()
_DUMMY_HASH = hash_password("not-a-real-password")  # keeps timing equal for unknown users

app = FastAPI(title="Pentest Workbench")
app.add_middleware(SessionMiddleware, secret_key=_load_secret_key(),
                   same_site="lax", max_age=8 * 3600, session_cookie="wb_session")
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


class NotAuthenticated(Exception):
    pass


@app.exception_handler(NotAuthenticated)
async def _redirect_to_login(request: Request, exc: NotAuthenticated):
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(StarletteHTTPException)
async def _http_error(request: Request, exc: StarletteHTTPException):
    return templates.TemplateResponse(
        request, "error.html", {"code": exc.status_code, "message": exc.detail},
        status_code=exc.status_code)


def require_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if not user:
        raise NotAuthenticated()
    return user


async def verify_csrf(request: Request, csrf: str = Form("")):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(csrf, expected):
        raise HTTPException(403, "Your form expired. Go back, reload the page and try again.")


# ---- public routes ---------------------------------------------------------

_failures: dict[str, list[float]] = {}
MAX_FAILS, WINDOW_SECONDS = 5, 300


def _recent_failures(ip: str) -> list[float]:
    cutoff = time.time() - WINDOW_SECONDS
    _failures[ip] = [t for t in _failures.get(ip, []) if t > cutoff]
    return _failures[ip]


@app.get("/health")
def health():
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/login")
def login_page(request: Request):
    if request.session.get("uid"):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""),
          db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    if len(_recent_failures(ip)) >= MAX_FAILS:
        return templates.TemplateResponse(
            request, "login.html",
            {"error": "Too many failed attempts. Wait a few minutes and try again."},
            status_code=429)
    user = db.query(User).filter(User.username == username.strip()).first()
    valid = verify_password(password, user.password_hash if user else _DUMMY_HASH)
    if not user or not valid:
        _failures.setdefault(ip, []).append(time.time())
        print(f"login failed for '{username.strip()[:40]}' from {ip}", flush=True)
        return templates.TemplateResponse(
            request, "login.html", {"error": "Wrong username or password."},
            status_code=401)
    request.session.clear()
    request.session.update(uid=user.id, username=user.username,
                           csrf=secrets.token_hex(16))
    return RedirectResponse("/", status_code=303)


# ---- routes that need a signed-in user ----------------------------------------

protected = APIRouter(dependencies=[Depends(require_user)])


@protected.post("/logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@protected.get("/")
def index(request: Request, import_result: str | None = None, db: Session = Depends(get_db)):
    engagements = db.query(Engagement).order_by(Engagement.id.desc()).all()
    return templates.TemplateResponse(
        request, "index.html",
        {"engagements": engagements, "import_result": import_result})


@protected.post("/engagements", dependencies=[Depends(verify_csrf)])
def create_engagement(client: str = Form(...), scope: str = Form(""),
                      rules: str = Form(""), db: Session = Depends(get_db)):
    e = Engagement(client=client.strip(), scope=scope, rules_of_engagement=rules)
    db.add(e)
    db.commit()
    return RedirectResponse(f"/engagements/{e.id}", status_code=303)


@protected.post("/engagements/{eid}/edit", dependencies=[Depends(verify_csrf)])
def edit_engagement(eid: int, client: str = Form(...), scope: str = Form(""),
                    rules: str = Form(""), db: Session = Depends(get_db)):
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    e.client = client.strip()
    e.scope = scope
    e.rules_of_engagement = rules
    db.commit()
    return RedirectResponse(f"/engagements/{eid}", status_code=303)


@protected.get("/engagements/{eid}/export")
def export_engagement(eid: int, db: Session = Depends(get_db)):
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    zip_bytes = export_import.build_export(e, UPLOAD_DIR)
    filename = f"{_filename_part(e.client, f'Engagement_{eid}')}_Engagement_Export.zip"
    return Response(zip_bytes, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@protected.post("/import", dependencies=[Depends(verify_csrf)])
async def import_engagement(file: UploadFile = File(...), db: Session = Depends(get_db)):
    data = await file.read()
    try:
        eng_kwargs, findings, drafts, warnings = export_import.restore_import(
            data, set(OWASP_2025))
    except export_import.ImportError_ as exc:
        return RedirectResponse(f"/?import_result={exc}", status_code=303)

    e = Engagement(**eng_kwargs)
    db.add(e)
    db.flush()  # assigns e.id without a full commit, so children can reference it

    for f in findings:
        finding = Finding(engagement_id=e.id, **f["kwargs"])
        db.add(finding)
        db.flush()
        for ev in f["evidence"]:
            stored = f"{uuid.uuid4().hex}{ev['ext']}"
            (UPLOAD_DIR / stored).write_bytes(ev["data"])
            db.add(Evidence(finding_id=finding.id, original_name=ev["original_name"],
                            stored_name=stored, sha256=ev["sha256"], caption=ev["caption"]))
        for r in f["retests"]:
            db.add(Retest(finding_id=finding.id, result=r["result"], notes=r["notes"],
                          tested_by=r["tested_by"]))
    for d in drafts:
        db.add(Draft(engagement_id=e.id, **d))
    db.commit()

    msg = (f"Imported '{e.client}' with {len(findings)} finding(s) and "
          f"{len(drafts)} draft(s).")
    if warnings:
        msg += " " + " ".join(warnings)
    return RedirectResponse(f"/engagements/{e.id}?import_result={msg}", status_code=303)


@protected.get("/engagements/{eid}")
def engagement_page(eid: int, request: Request, draft: int | None = None,
                    edit_finding: int | None = None, import_result: str | None = None,
                    db: Session = Depends(get_db)):
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    draft_obj = None
    if draft is not None:
        draft_obj = db.get(Draft, draft)
        if draft_obj and draft_obj.engagement_id != eid:
            draft_obj = None
    edit_obj, edit_metrics = None, {}
    if edit_finding is not None:
        edit_obj = db.get(Finding, edit_finding)
        if edit_obj and edit_obj.engagement_id != eid:
            edit_obj = None
        if edit_obj and edit_obj.cvss_vector:
            try:
                edit_metrics = cvss.parse_vector(edit_obj.cvss_vector)
            except cvss.InvalidVector:
                edit_metrics = {}
    severity_counts = {key: 0 for key, _ in SEVERITY_BUCKETS}
    for f in e.findings:
        severity_counts[_severity_bucket(f.severity)] = \
            severity_counts.get(_severity_bucket(f.severity), 0) + 1
    for d in e.drafts:
        severity_counts[_severity_bucket(d.risk)] = \
            severity_counts.get(_severity_bucket(d.risk), 0) + 1
    return templates.TemplateResponse(
        request, "engagement.html",
        {"e": e, "categories": OWASP_2025, "retest_results": RETEST_RESULTS,
         "draft": draft_obj, "edit_finding": edit_obj, "edit_metrics": edit_metrics,
         "import_result": import_result,
         "severity_buckets": SEVERITY_BUCKETS, "severity_counts": severity_counts,
         "severity_total": len(e.findings) + len(e.drafts)})


@protected.get("/engagements/{eid}/findings/new")
def new_finding_page(eid: int, request: Request, draft: int | None = None,
                     db: Session = Depends(get_db)):
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    draft_obj = db.get(Draft, draft) if draft is not None else None
    if draft_obj and draft_obj.engagement_id != eid:
        draft_obj = None
    return templates.TemplateResponse(
        request, "new_finding.html",
        {"e": e, "categories": OWASP_2025, "draft": draft_obj,
         "edit_finding": None, "edit_metrics": {}, "retest_results": RETEST_RESULTS})


@protected.post("/engagements/{eid}/findings", dependencies=[Depends(verify_csrf)])
async def create_finding(eid: int, request: Request, title: str = Form(...),
                         owasp_category: str = Form(...),
                         affected_url: str = Form(""), summary: str = Form(""),
                         steps: str = Form(""), impact: str = Form(""),
                         remediation: str = Form(""),
                         cvss_av: str = Form(...), cvss_ac: str = Form(...),
                         cvss_pr: str = Form(...), cvss_ui: str = Form(...),
                         cvss_s: str = Form(...), cvss_c: str = Form(...),
                         cvss_i: str = Form(...), cvss_a: str = Form(...),
                         from_draft: int | None = Form(None),
                         evidence_files: list[UploadFile | str] = File(default=[]),
                          evidence_captions: list[str] = Form(default=[]),
                         db: Session = Depends(get_db)):
    if not db.get(Engagement, eid):
        raise HTTPException(404, "That engagement does not exist.")
    if owasp_category not in OWASP_2025:
        raise HTTPException(400, "Unknown OWASP category.")
    draft = db.get(Draft, from_draft) if from_draft is not None else None
    if draft and draft.engagement_id != eid:
        draft = None
    imported_evidence = []
    if draft:
        source = (draft.source or "import").upper()
        for value, filename, caption in (
            (draft.raw_request, f"{source}_Request.txt", "Imported request"),
            (draft.raw_response, f"{source}_Response.txt", "Imported response"),
            (draft.evidence, f"{source}_Evidence.txt", "Scanner evidence"),
        ):
            if value:
                content = value.encode("utf-8")
                if len(content) > MAX_BYTES:
                    raise HTTPException(400, f"{filename} exceeds the 5 MB evidence limit.")
                imported_evidence.append((filename, caption, content))
    # The score is always computed here from the submitted metrics, never
    # taken from a hidden field, so a client cannot submit a fake score.
    try:
        result = cvss.score_metrics({"AV": cvss_av, "AC": cvss_ac, "PR": cvss_pr,
                                     "UI": cvss_ui, "S": cvss_s, "C": cvss_c,
                                     "I": cvss_i, "A": cvss_a})
    except cvss.InvalidVector as exc:
        raise HTTPException(400, f"Invalid CVSS metrics: {exc}")
    finding = Finding(engagement_id=eid, title=title.strip(), owasp_category=owasp_category,
                      severity=result.severity, affected_url=affected_url, summary=summary,
                      steps=steps, impact=impact, remediation=remediation,
                      cvss_vector=result.vector, cvss_score=result.score,
                      reported_by=request.session.get("username", ""))
    db.add(finding)
    db.flush()  # assigns finding.id so evidence rows below can reference it
    for index, file in enumerate(evidence_files):
        # A browser's empty "no file chosen" <input multiple> can arrive here
        # as a bare string instead of an UploadFile; skip anything that isn't
        # a real uploaded file rather than letting it 500 or raise a 422.
        # Checked against Starlette's base UploadFile (not fastapi.UploadFile,
        # a subclass of it): allowing "UploadFile | str" in the type hint
        # below makes FastAPI construct plain Starlette instances here, which
        # would otherwise fail an isinstance check against the subclass.
        if isinstance(file, StarletteUploadFile) and file.filename:
            caption = evidence_captions[index] if index < len(evidence_captions) else ""
            db.add(await _save_evidence_file(file, finding.id, caption))
    for filename, caption, content in imported_evidence:
        stored = f"{uuid.uuid4().hex}.txt"
        (UPLOAD_DIR / stored).write_bytes(content)
        db.add(Evidence(finding_id=finding.id, original_name=filename,
                        stored_name=stored, sha256=hashlib.sha256(content).hexdigest(),
                        caption=caption))
    if draft:
        db.delete(draft)
    db.commit()
    return RedirectResponse(f"/engagements/{eid}", status_code=303)


@protected.post("/drafts/{did}/dismiss", dependencies=[Depends(verify_csrf)])
def dismiss_draft(did: int, db: Session = Depends(get_db)):
    d = db.get(Draft, did)
    if not d:
        raise HTTPException(404, "That draft does not exist.")
    eid = d.engagement_id
    db.delete(d)
    db.commit()
    return RedirectResponse(f"/engagements/{eid}", status_code=303)


def _save_drafts(db: Session, eid: int, items: list[importers.DraftData]) -> tuple[int, int]:
    existing = {row[0] for row in db.query(Draft.dedup_key).filter(Draft.engagement_id == eid)}
    imported = skipped = 0
    for item in items:
        if item.dedup_key in existing:
            skipped += 1
            continue
        db.add(Draft(engagement_id=eid, source=item.source, title=item.title,
                     risk=item.risk, method=item.method, url=item.url,
                     description=item.description, evidence=item.evidence,
                     solution=item.solution, raw_request=item.raw_request,
                     raw_response=item.raw_response, dedup_key=item.dedup_key))
        existing.add(item.dedup_key)
        imported += 1
    db.commit()
    return imported, skipped


def _scope_suffix(skipped_hosts: dict[str, int]) -> str:
    if not skipped_hosts:
        return ""
    parts = [f"{host or '(unknown host)'} ({n})" for host, n in sorted(skipped_hosts.items())]
    return f" {sum(skipped_hosts.values())} skipped as out of scope: {', '.join(parts)}."


@protected.post("/engagements/{eid}/import/zap", dependencies=[Depends(verify_csrf)])
async def import_zap(eid: int, file: UploadFile = File(...),
                     response_file: UploadFile | None = File(None),
                     db: Session = Depends(get_db)):
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    scope_hosts = importers.extract_scope_hosts(e.scope)
    data = await file.read()
    try:
        # ZAP exports in two shapes: an Alerts XML report (automatic, already
        # classified vulnerabilities -> may contain several alerts), or a
        # single saved message pair (<Message>, from "Save XML Message" on
        # one History row -> just one request/response, not yet classified).
        if b"<OWASPZAPReport" in data[:500] or b"<alertitem>" in data:
            items, skipped_hosts = importers.parse_zap_xml(data, scope_hosts)
        elif b"<Message>" in data[:200] or data.lstrip().startswith(b"<Message"):
            resp_data = await response_file.read() if response_file else None
            draft, skipped_hosts = importers.parse_zap_message_pair(data, resp_data, scope_hosts)
            items = [draft] if draft else []
        else:
            raise importers.ImportError_(
                "That does not look like a ZAP Alerts XML report or a ZAP "
                "'Save XML Message' export.")
    except importers.ImportError_ as exc:
        return RedirectResponse(f"/engagements/{eid}?import_result={exc}", status_code=303)
    imported, skipped = _save_drafts(db, eid, items)
    msg = (f"ZAP import: {imported} new draft(s), {skipped} already imported (skipped)."
          + _scope_suffix(skipped_hosts))
    return RedirectResponse(f"/engagements/{eid}?import_result={msg}", status_code=303)


@protected.post("/engagements/{eid}/import/burp", dependencies=[Depends(verify_csrf)])
async def import_burp(eid: int, file: UploadFile = File(...), db: Session = Depends(get_db)):
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    scope_hosts = importers.extract_scope_hosts(e.scope)
    data = await file.read()
    try:
        # Burp's "Save items" export (Proxy > HTTP history, select one or
        # more rows, right-click -> Save items): <items><item>...</item></items>,
        # each item already holding both its request and response.
        items, skipped_hosts = importers.parse_burp_items(data, scope_hosts)
    except importers.ImportError_ as exc:
        return RedirectResponse(f"/engagements/{eid}?import_result={exc}", status_code=303)
    imported, skipped = _save_drafts(db, eid, items)
    msg = (f"Burp import: {imported} new draft(s), {skipped} already imported (skipped)."
          + _scope_suffix(skipped_hosts))
    return RedirectResponse(f"/engagements/{eid}?import_result={msg}", status_code=303)


@protected.post("/engagements/{eid}/drafts/manual", dependencies=[Depends(verify_csrf)])
def save_manual_draft(eid: int, title: str = Form(""), affected_url: str = Form(""),
                      summary: str = Form(""), steps: str = Form(""),
                      impact: str = Form(""), remediation: str = Form(""),
                      db: Session = Depends(get_db)):
    """An escape hatch for the 'Record a finding' form: if you're partway
    through and need to stop, this saves whatever you've typed as a draft
    instead of losing it, with no required fields. Promote it later from
    the Drafts list once you're ready to finish it."""
    if not db.get(Engagement, eid):
        raise HTTPException(404, "That engagement does not exist.")
    parts = []
    if summary:
        parts.append(summary)
    if steps:
        parts.append("Steps:\n" + steps)
    if impact:
        parts.append("Impact:\n" + impact)
    dedup = hashlib.sha256(
        f"manual|{title}|{affected_url}|{os.urandom(8).hex()}".encode()).hexdigest()
    db.add(Draft(engagement_id=eid, source="manual", title=title.strip() or "Untitled draft",
                 url=affected_url, description="\n\n".join(parts),
                 solution=remediation, dedup_key=dedup))
    db.commit()
    return RedirectResponse(f"/engagements/{eid}", status_code=303)


@protected.post("/findings/{fid}/edit", dependencies=[Depends(verify_csrf)])
async def edit_finding(fid: int, title: str = Form(...), owasp_category: str = Form(...),
                 affected_url: str = Form(""), summary: str = Form(""),
                 steps: str = Form(""), impact: str = Form(""),
                 remediation: str = Form(""),
                 cvss_av: str = Form(...), cvss_ac: str = Form(...),
                 cvss_pr: str = Form(...), cvss_ui: str = Form(...),
                 cvss_s: str = Form(...), cvss_c: str = Form(...),
                 cvss_i: str = Form(...), cvss_a: str = Form(...),
                 evidence_files: list[UploadFile | str] = File(default=[]),
                 evidence_captions: list[str] = Form(default=[]),
                 db: Session = Depends(get_db)):
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "That finding does not exist.")
    if owasp_category not in OWASP_2025:
        raise HTTPException(400, "Unknown OWASP category.")
    try:
        result = cvss.score_metrics({"AV": cvss_av, "AC": cvss_ac, "PR": cvss_pr,
                                     "UI": cvss_ui, "S": cvss_s, "C": cvss_c,
                                     "I": cvss_i, "A": cvss_a})
    except cvss.InvalidVector as exc:
        raise HTTPException(400, f"Invalid CVSS metrics: {exc}")
    f.title = title.strip()
    f.owasp_category = owasp_category
    f.affected_url = affected_url
    f.summary = summary
    f.steps = steps
    f.impact = impact
    f.remediation = remediation
    f.cvss_vector = result.vector
    f.cvss_score = result.score
    f.severity = result.severity
    for index, file in enumerate(evidence_files):
        if isinstance(file, StarletteUploadFile) and file.filename:
            caption = evidence_captions[index] if index < len(evidence_captions) else ""
            db.add(await _save_evidence_file(file, f.id, caption))
    db.commit()
    return RedirectResponse(f"/engagements/{f.engagement_id}", status_code=303)


@protected.post("/findings/{fid}/delete", dependencies=[Depends(verify_csrf)])
def delete_finding(fid: int, db: Session = Depends(get_db)):
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "That finding does not exist.")
    eid = f.engagement_id
    db.delete(f)  # cascades to this finding's evidence and retests
    db.commit()
    return RedirectResponse(f"/engagements/{eid}", status_code=303)


@protected.post("/findings/{fid}/retests", dependencies=[Depends(verify_csrf)])
def create_retest(fid: int, request: Request, result: str = Form(...),
                  notes: str = Form(""), db: Session = Depends(get_db)):
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "That finding does not exist.")
    if result not in RETEST_RESULTS:
        raise HTTPException(400, "Unknown retest result.")
    db.add(Retest(finding_id=fid, result=result, notes=notes,
                  tested_by=request.session.get("username", "")))
    f.status = "Resolved" if result == "Fixed" else "Open"
    db.commit()
    return RedirectResponse(f"/engagements/{f.engagement_id}", status_code=303)


async def _save_evidence_file(file: UploadFile, finding_id: int, caption: str) -> Evidence:
    """Validates and stores one uploaded evidence file, returning the new
    (not yet committed) Evidence row. Shared by the standalone 'Add evidence'
    upload and by evidence attached directly on the 'Record a finding' form."""
    ext = Path(file.filename or "").suffix.lower()
    if ext not in ALLOWED_EXT:
        raise HTTPException(400, f"File type '{ext or 'none'}' is not allowed. "
                                 "Use .png, .jpg or .txt.")
    data = await file.read()
    if len(data) > MAX_BYTES:
        raise HTTPException(400, "That file is larger than 5 MB.")
    stored = f"{uuid.uuid4().hex}{ext}"  # never trust the user's filename
    (UPLOAD_DIR / stored).write_bytes(data)
    return Evidence(finding_id=finding_id, original_name=Path(file.filename).name,
                    stored_name=stored, sha256=hashlib.sha256(data).hexdigest(),
                    caption=caption.strip()[:300])


@protected.post("/findings/{fid}/evidence", dependencies=[Depends(verify_csrf)])
async def upload_evidence(fid: int, caption: str = Form(""),
                          file: UploadFile = File(...), db: Session = Depends(get_db)):
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "That finding does not exist.")
    db.add(await _save_evidence_file(file, fid, caption))
    db.commit()
    return RedirectResponse(f"/engagements/{f.engagement_id}", status_code=303)


@protected.get("/evidence/{evid}/file")
def evidence_file(evid: int, db: Session = Depends(get_db)):
    ev = db.get(Evidence, evid)
    if not ev:
        raise HTTPException(404, "That evidence file does not exist.")
    return FileResponse(UPLOAD_DIR / ev.stored_name,
                        headers={"X-Content-Type-Options": "nosniff"})


@protected.post("/evidence/{evid}/caption", dependencies=[Depends(verify_csrf)])
def edit_evidence_caption(evid: int, caption: str = Form(""),
                          db: Session = Depends(get_db)):
    ev = db.get(Evidence, evid)
    if not ev:
        raise HTTPException(404, "That evidence file does not exist.")
    engagement_id = ev.finding.engagement_id
    ev.caption = caption.strip()[:300]
    db.commit()
    return RedirectResponse(f"/engagements/{engagement_id}", status_code=303)


def _render(template: str, request: Request, for_pdf: bool, **context) -> str:
    def src(ev: Evidence) -> str:
        # The PDF renderer reads files from disk; the browser uses the HTTP route.
        return (UPLOAD_DIR / ev.stored_name).as_uri() if for_pdf else f"/evidence/{ev.id}/file"
    return templates.get_template(template).render(request=request, src=src, **context)


def _pdf(html: str, filename: str) -> Response:
    try:
        from weasyprint import HTML
    except OSError:
        raise HTTPException(503, "PDF export needs the WeasyPrint system libraries. "
                                 "Run the workbench with Docker.")
    return Response(HTML(string=html).write_pdf(), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _filename_part(value: str, fallback: str, limit: int = 60) -> str:
    part = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_")[:limit].strip("_")
    return part or fallback


def _get_engagement(db: Session, eid: int) -> Engagement:
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "That engagement does not exist.")
    return e


def _get_finding(db: Session, fid: int) -> Finding:
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "That finding does not exist.")
    return f


def _highest_severity(e: Engagement) -> str:
    order = ["Critical", "High", "Medium", "Low", "Info"]
    present = {f.severity for f in e.findings}
    for s in order:
        if s in present:
            return s
    return "None"


@protected.get("/engagements/{eid}/report.html")
def report_html(eid: int, request: Request, db: Session = Depends(get_db)):
    e = _get_engagement(db, eid)
    return Response(_render("report.html", request, False, e=e,
                            highest_severity=_highest_severity(e)), media_type="text/html")


@protected.get("/engagements/{eid}/report.pdf")
def report_pdf(eid: int, request: Request, db: Session = Depends(get_db)):
    e = _get_engagement(db, eid)
    client_name = _filename_part(e.client, f"Engagement_{eid}")
    return _pdf(_render("report.html", request, True, e=e,
                        highest_severity=_highest_severity(e)),
               f"{client_name}_Penetration_Test_Report.pdf")


@protected.get("/engagements/{eid}/report.docx")
def report_docx(eid: int, db: Session = Depends(get_db)):
    e = _get_engagement(db, eid)
    client_name = _filename_part(e.client, f"Engagement_{eid}")
    filename = f"{client_name}_Penetration_Test_Report.docx"
    return Response(docx_reports.engagement_docx(e, UPLOAD_DIR),
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@protected.get("/findings/{fid}/report.html")
def finding_report_html(fid: int, request: Request, db: Session = Depends(get_db)):
    f = _get_finding(db, fid)
    return Response(_render("finding_report.html", request, False, f=f, e=f.engagement),
                    media_type="text/html")


@protected.get("/findings/{fid}/report.pdf")
def finding_report_pdf(fid: int, request: Request, db: Session = Depends(get_db)):
    f = _get_finding(db, fid)
    client_name = _filename_part(f.engagement.client, f"Engagement_{f.engagement_id}")
    finding_title = _filename_part(f.title, f"Finding_{fid}", limit=70)
    return _pdf(_render("finding_report.html", request, True, f=f, e=f.engagement),
                f"{client_name}_Finding_{fid}_{finding_title}_Report.pdf")


@protected.get("/findings/{fid}/report.docx")
def finding_report_docx(fid: int, db: Session = Depends(get_db)):
    f = _get_finding(db, fid)
    client_name = _filename_part(f.engagement.client, f"Engagement_{f.engagement_id}")
    finding_title = _filename_part(f.title, f"Finding_{fid}", limit=70)
    filename = f"{client_name}_Finding_{fid}_{finding_title}_Report.docx"
    return Response(docx_reports.finding_docx(f, f.engagement, UPLOAD_DIR),
                    media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


app.include_router(protected)
