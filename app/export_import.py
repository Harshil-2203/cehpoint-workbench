"""Export an engagement (and everything under it) to a single .zip file, and
import that zip back into this or any other install of the workbench.

The zip holds one JSON file (all the structured data) plus the evidence
files themselves, so nothing is lost and nothing needs the original
database to still exist. This is the backup/restore feature, and it also
doubles as how a reviewer loads the included sample engagement: export it
once, ship the .zip with the release, import it on a clean install.
"""
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from .cvss import severity_for

FORMAT = "pentest-workbench-export-v1"
ALLOWED_EXT = {".png", ".jpg", ".jpeg", ".txt"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
FALLBACK_CATEGORY = "A02 Security Misconfiguration"


class ImportError_(ValueError):
    """Raised when a file isn't a recognizable export from this workbench."""


def build_export(engagement, upload_dir: Path) -> bytes:
    """engagement is a loaded Engagement ORM object (with .findings, each
    with .evidence and .retests, and .drafts)."""
    def iso(dt):
        return dt.isoformat() if dt else None

    data = {
        "format": FORMAT,
        "exported_at": datetime.now(UTC).isoformat(),
        "engagement": {
            "client": engagement.client,
            "scope": engagement.scope,
            "rules_of_engagement": engagement.rules_of_engagement,
            "created_at": iso(engagement.created_at),
        },
        "findings": [],
        "drafts": [],
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in engagement.findings:
            finding_data = {
                "title": f.title, "owasp_category": f.owasp_category,
                "severity": f.severity, "affected_url": f.affected_url,
                "steps": f.steps, "remediation": f.remediation,
                "cvss_vector": f.cvss_vector, "cvss_score": f.cvss_score,
                "summary": f.summary, "impact": f.impact, "status": f.status,
                "reported_by": f.reported_by, "created_at": iso(f.created_at),
                "evidence": [], "retests": [],
            }
            for ev in f.evidence:
                src = upload_dir / ev.stored_name
                included = src.exists()
                if included:
                    zf.write(src, f"evidence/{ev.stored_name}")
                finding_data["evidence"].append({
                    "original_name": ev.original_name, "stored_name": ev.stored_name,
                    "sha256": ev.sha256, "caption": ev.caption,
                    "created_at": iso(ev.created_at), "file_included": included,
                })
            for r in f.retests:
                finding_data["retests"].append({
                    "result": r.result, "notes": r.notes,
                    "tested_by": r.tested_by, "tested_at": iso(r.tested_at),
                })
            data["findings"].append(finding_data)

        for d in engagement.drafts:
            data["drafts"].append({
                "source": d.source, "title": d.title, "risk": d.risk,
                "method": d.method, "url": d.url, "description": d.description,
                "evidence": d.evidence, "solution": d.solution,
                "raw_request": d.raw_request, "raw_response": d.raw_response,
                "dedup_key": d.dedup_key, "created_at": iso(d.created_at),
            })

        zf.writestr("data.json", json.dumps(data, indent=2))
    return buf.getvalue()


def restore_import(zip_bytes: bytes, owasp_choices: set[str]):
    """Parses an export zip and returns (engagement_kwargs, findings, drafts,
    warnings) for the caller to write into the database. Does no DB or
    filesystem writes itself, so it can be unit-tested without a database."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        raise ImportError_("That file is not a valid .zip export.")
    try:
        raw = zf.read("data.json")
    except KeyError:
        raise ImportError_(
            "That zip has no data.json; it doesn't look like an export "
            "produced by this workbench's own Export feature.")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise ImportError_("data.json in that zip is not valid JSON.")
    if data.get("format") != FORMAT:
        raise ImportError_(
            "Unrecognized export format. This importer only reads exports "
            "produced by this workbench's own Export feature.")

    warnings: list[str] = []
    eng = data.get("engagement", {})
    engagement_kwargs = {
        "client": (eng.get("client") or "Imported engagement").strip()[:200],
        "scope": eng.get("scope") or "",
        "rules_of_engagement": eng.get("rules_of_engagement") or "",
    }

    findings = []
    for f in data.get("findings", []):
        title = (f.get("title") or "Imported finding").strip()[:300]

        category = f.get("owasp_category", "")
        if category not in owasp_choices:
            warnings.append(f"'{title}': unknown OWASP category "
                            f"'{category}', set to {FALLBACK_CATEGORY}.")
            category = FALLBACK_CATEGORY

        score = f.get("cvss_score")
        severity = f.get("severity", "")
        if severity not in VALID_SEVERITIES:
            if isinstance(score, (int, float)) and 0 <= score <= 10:
                severity = severity_for(round(score, 1))
            else:
                warnings.append(f"'{title}': invalid severity, set to Medium.")
                severity = "Medium"

        evidence_files = []
        for ev in f.get("evidence", []):
            stored_name = ev.get("stored_name", "")
            original_name = ev.get("original_name", stored_name) or "evidence"
            ext = Path(stored_name).suffix.lower()
            try:
                file_bytes = zf.read(f"evidence/{stored_name}")
            except KeyError:
                warnings.append(f"'{title}': evidence file missing from "
                                f"zip, skipped ({original_name}).")
                continue
            if ext not in ALLOWED_EXT:
                warnings.append(f"'{title}': evidence has a disallowed file "
                                f"type '{ext}', skipped ({original_name}).")
                continue
            actual_hash = hashlib.sha256(file_bytes).hexdigest()
            if ev.get("sha256") and ev["sha256"] != actual_hash:
                warnings.append(
                    f"'{title}': hash in data.json did not match the file's "
                    f"actual contents for {original_name}; the recomputed "
                    f"hash was kept (the file may have been altered).")
            evidence_files.append({
                "data": file_bytes, "ext": ext, "sha256": actual_hash,
                "original_name": original_name[:300],
                "caption": (ev.get("caption") or "")[:300],
            })

        findings.append({
            "kwargs": {
                "title": title, "owasp_category": category, "severity": severity,
                "affected_url": (f.get("affected_url") or "")[:500],
                "steps": f.get("steps", "") or "",
                "remediation": f.get("remediation", "") or "",
                "cvss_vector": (f.get("cvss_vector") or "")[:80],
                "cvss_score": score if isinstance(score, (int, float)) else None,
                "summary": f.get("summary", "") or "", "impact": f.get("impact", "") or "",
                "status": f.get("status") if f.get("status") in ("Open", "Resolved") else "Open",
                "reported_by": (f.get("reported_by") or "")[:80],
            },
            "evidence": evidence_files,
            "retests": [{
                "result": r.get("result") if r.get("result") in
                          ("Fixed", "Partially fixed", "Not fixed") else "Not fixed",
                "notes": r.get("notes", "") or "",
                "tested_by": (r.get("tested_by") or "")[:80],
            } for r in f.get("retests", [])],
        })

    drafts = []
    for d in data.get("drafts", []):
        drafts.append({
            "source": (d.get("source") or "zap")[:10],
            "title": (d.get("title") or "Imported draft")[:300],
            "risk": (d.get("risk") or "")[:20], "method": (d.get("method") or "")[:10],
            "url": (d.get("url") or "")[:500], "description": d.get("description", "") or "",
            "evidence": d.get("evidence", "") or "", "solution": d.get("solution", "") or "",
            "raw_request": d.get("raw_request", "") or "",
            "raw_response": d.get("raw_response", "") or "",
            "dedup_key": (d.get("dedup_key") or "")[:64] or hashlib.sha256(
                (d.get("title", "") + d.get("url", "")).encode()).hexdigest(),
        })

    return engagement_kwargs, findings, drafts, warnings
