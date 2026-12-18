"""Build Microsoft Word reports from engagement and finding records."""
from io import BytesIO
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor


def _clean_text(value: str) -> str:
    lines = [line.strip() for line in value.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(line for line in lines if line)


def _configure_document(doc):
    # Use a plain black type system with restrained heading sizes.
    sizes = {"Normal": 10.5, "Title": 22, "Heading 1": 16,
             "Heading 2": 13, "Heading 3": 11}
    for name, size in sizes.items():
        style = doc.styles[name]
        style.font.name = "Arial"
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.font.bold = name != "Normal"
        style.paragraph_format.space_before = Pt(0 if name == "Normal" else 8)
        style.paragraph_format.space_after = Pt(4)
        style.paragraph_format.line_spacing = 1.0
        if name.startswith("Heading"):
            style.paragraph_format.keep_with_next = True


def _format_tables(doc):
    for table in doc.tables:
        table.style = "Table Grid"
        for row_index, row in enumerate(table.rows):
            for cell_index, cell in enumerate(row.cells):
                for paragraph in cell.paragraphs:
                    paragraph.paragraph_format.space_before = Pt(0)
                    paragraph.paragraph_format.space_after = Pt(2)
                    paragraph.paragraph_format.line_spacing = 1.0
                    for run in paragraph.runs:
                        run.font.name = "Arial"
                        run.font.size = Pt(9.5)
                        run.font.color.rgb = RGBColor(0, 0, 0)
                        if row_index == 0 or cell_index == 0:
                            run.bold = True


def _paragraph(doc, label: str, value: str | None):
    if not value:
        return
    p = doc.add_paragraph()
    p.add_run(label + ": ").bold = True
    p.add_run(value)


def _section(doc, heading: str, value: str | None):
    if value:
        doc.add_heading(heading, level=2)
        doc.add_paragraph(value)


def _evidence(doc, finding, upload_dir: Path):
    if not finding.evidence:
        return
    doc.add_heading("Evidence", level=2)
    for index, ev in enumerate(finding.evidence, 1):
        doc.add_heading(f"Evidence {index}: {ev.caption or ev.original_name}", level=3)
        path = upload_dir / ev.stored_name
        if not path.is_file():
            doc.add_paragraph(f"File not found: {ev.original_name}")
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg"}:
            try:
                from PIL import Image, ImageOps
                with Image.open(path) as image:
                    image = ImageOps.exif_transpose(image)
                    if image.mode not in {"RGB", "RGBA"}:
                        image = image.convert("RGB")
                    normalized = BytesIO()
                    image.save(normalized, format="PNG")
                normalized.seek(0)
                doc.add_picture(normalized, width=Inches(6))
            except Exception as exc:
                doc.add_paragraph(f"Could not embed image: {ev.original_name} ({exc})")
        elif path.suffix.lower() == ".txt":
            content = path.read_text(encoding="utf-8", errors="replace")
            p = doc.add_paragraph()
            run = p.add_run(content)
            run.font.name = "Arial"
        doc.add_paragraph(f"SHA-256: {ev.sha256}")


def _finding(doc, finding, upload_dir: Path, index: int, page_break: bool):
    if page_break:
        doc.add_page_break()
    doc.add_heading(f"{index}. {finding.title}", level=1)
    _paragraph(doc, "Severity", f"{finding.severity}" +
               (f" (CVSS {finding.cvss_score:.1f})" if finding.cvss_score is not None else ""))
    _paragraph(doc, "OWASP Top 10:2025", finding.owasp_category)
    _paragraph(doc, "Affected URL", finding.affected_url or "Not specified")
    _paragraph(doc, "CVSS vector", finding.cvss_vector)
    _section(doc, "Summary", finding.summary)
    _section(doc, "Steps to reproduce", finding.steps)
    _section(doc, "Impact", finding.impact)
    _evidence(doc, finding, upload_dir)
    _section(doc, "Recommended remediation", finding.remediation)
    if finding.retests:
        doc.add_heading("Retest history", level=2)
        for retest in finding.retests:
            date = retest.tested_at.strftime("%d %b %Y") if retest.tested_at else ""
            _paragraph(doc, "Retest", f"{date} — {retest.result}")
            _paragraph(doc, "Tested by", retest.tested_by)
            _paragraph(doc, "Notes", retest.notes)


def engagement_docx(engagement, upload_dir: Path) -> bytes:
    doc = Document()
    _configure_document(doc)
    doc.add_heading(engagement.client, 0)
    p = doc.add_paragraph("Penetration Test Report")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _paragraph(doc, "Prepared", engagement.created_at.strftime("%d %B %Y") if engagement.created_at else "")
    _section(doc, "Scope", engagement.scope)
    _section(doc, "Rules of engagement", engagement.rules_of_engagement)

    doc.add_page_break()
    doc.add_heading("Executive summary", level=1)
    counts = {s: sum(1 for f in engagement.findings if f.severity == s)
              for s in ("Critical", "High", "Medium", "Low", "Info")}
    table = doc.add_table(rows=1, cols=2)
    table.style = "Table Grid"
    table.rows[0].cells[0].text = "Severity"
    table.rows[0].cells[1].text = "Findings"
    for severity, count in counts.items():
        row = table.add_row().cells
        row[0].text, row[1].text = severity, str(count)

    doc.add_page_break()
    doc.add_heading("Findings at a glance", level=1)
    toc = doc.add_table(rows=1, cols=4)
    toc.style = "Table Grid"
    for cell, heading in zip(toc.rows[0].cells, ("#", "Finding", "OWASP category", "Severity")):
        cell.text = heading
    for index, finding in enumerate(engagement.findings, 1):
        row = toc.add_row().cells
        row[0].text, row[1].text = str(index), finding.title
        row[2].text, row[3].text = finding.owasp_category, finding.severity

    for index, finding in enumerate(engagement.findings, 1):
        _finding(doc, finding, upload_dir, index, page_break=True)

    tested = [(f, r) for f in engagement.findings for r in f.retests]
    if tested:
        doc.add_page_break()
        doc.add_heading("Retest summary", level=1)
        doc.add_paragraph("Finding — Date — Result — Notes")
        for finding, retest in tested:
            date = retest.tested_at.strftime("%d %b %Y") if retest.tested_at else ""
            _paragraph(doc, "Finding", finding.title)
            _paragraph(doc, "Date", date)
            _paragraph(doc, "Result", retest.result)
            _paragraph(doc, "Notes", retest.notes)
    _format_tables(doc)
    stream = BytesIO()
    doc.save(stream)
    return stream.getvalue()


def finding_docx(finding, engagement, upload_dir: Path) -> bytes:
    doc = Document()
    _configure_document(doc)
    doc.add_heading(finding.title, 0)
    p = doc.add_paragraph(engagement.client)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _paragraph(doc, "Reported by", finding.reported_by or "Tester")
    _paragraph(doc, "Date", finding.created_at.strftime("%d %B %Y") if finding.created_at else "")
    _finding(doc, finding, upload_dir, 1, page_break=False)
    _format_tables(doc)
    stream = BytesIO()
    doc.save(stream)
    return stream.getvalue()
