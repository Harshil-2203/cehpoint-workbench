"""Parsers that turn a ZAP or Burp export into Draft rows.

ZAP's Alerts XML already identifies vulnerabilities (name, risk, evidence),
so each <alertitem> becomes one draft automatically.

Burp Community has no built-in scanner: a Burp export is just a captured
request (and, if saved, its response). It cannot say "this is SQL injection"
on its own, so a Burp import creates one draft per request/response pair,
holding the raw evidence, for the tester to classify when promoting it to a
finding (choosing the OWASP category and CVSS metrics themselves).
"""
import base64
import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field


class ImportError_(ValueError):
    """Raised when a file isn't a recognizable ZAP or Burp export."""


@dataclass
class DraftData:
    source: str
    title: str
    dedup_key: str
    risk: str = ""
    method: str = ""
    url: str = ""
    description: str = ""
    evidence: str = ""
    solution: str = ""
    raw_request: str = ""
    raw_response: str = ""


def _dedup_key(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()


# ---- scope checking ---------------------------------------------------------
# A ZAP or Burp export can include traffic to hosts that were never part of
# this engagement (another tab open at the same time, an ad or CDN domain,
# a misclick). Since testing anything but the declared target is explicitly
# out of scope for this project, imports are checked against the engagement's
# own Scope text and anything outside it is skipped rather than silently
# imported. This is a convenience check, not a guarantee: it only recognizes
# hosts actually written in the Scope field, so a vague or empty Scope field
# disables filtering entirely (every item is imported, same as before).

_HOST_PATTERN = re.compile(
    r"(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)(?::\d+)?")

# A clause boundary is a comma, semicolon, newline, or a period that is NOT
# immediately followed by another character (a sentence-ending period has a
# space or end-of-string after it; a domain's internal period, as in
# "cehpoint.com", is always followed directly by another letter, never a
# space). Splitting this way lets "Out of scope" be recognized anywhere in
# the text, on the same line or even the same sentence as the in-scope part,
# rather than only when it starts its own line.
_CLAUSE_SPLIT = re.compile(r"[;\n,]|\.(?=\s|$)")

_EXCLUSION_SIGNAL = re.compile(
    r"\b(out of scope|excluded?|excluding|not in scope|do not|don't|"
    r"never|except|not)\b", re.IGNORECASE)


def extract_scope_hosts(scope_text: str) -> set[str]:
    """Pulls hostnames (e.g. 'localhost', 'example.com') out of a free-text
    Scope field, skipping any clause that reads as an exclusion ('Out of
    scope: ...', 'do not test ...', 'except ...'), wherever that clause
    appears in the text. Returns an empty set if nothing host-like is found
    at all, which callers treat as 'scope unknown, do not filter'."""
    hosts: set[str] = set()
    for clause in _CLAUSE_SPLIT.split(scope_text or ""):
        if _EXCLUSION_SIGNAL.search(clause):
            continue  # this clause is describing what's excluded, not included
        for match in _HOST_PATTERN.finditer(clause):
            host = match.group(1).lower().rstrip(".")
            if host and ("." in host or host == "localhost") and not host.isdigit():
                hosts.add(host)
    return hosts


def _host_in_scope(host: str, scope_hosts: set[str]) -> bool:
    host = (host or "").lower().split(":")[0]
    return not scope_hosts or host in scope_hosts


# ---- ZAP Alerts XML ---------------------------------------------------------

def parse_zap_xml(data: bytes, scope_hosts: set[str] | None = None
                  ) -> tuple[list[DraftData], dict[str, int]]:
    """Returns (drafts, skipped_hosts) where skipped_hosts maps an
    out-of-scope host to how many alerts were skipped because of it.
    scope_hosts=None (or empty) disables scope filtering entirely."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ImportError_(f"That file is not valid XML ({exc}).")
    sites = root.findall(".//site")
    alertitems = root.findall(".//alertitem") if not sites else []
    if not sites and not alertitems:
        raise ImportError_(
            "No <alertitem> entries found. This does not look like a ZAP "
            "Alerts XML export (Alerts tab -> Export Selected Alerts to File, "
            "or Report -> Generate Report -> XML).")
    drafts: list[DraftData] = []
    skipped_hosts: dict[str, int] = {}

    def _emit(item, site_host: str) -> DraftData | None:
        if scope_hosts and not _host_in_scope(site_host, scope_hosts):
            skipped_hosts[site_host] = skipped_hosts.get(site_host, 0) + 1
            return None
        name = (item.findtext("name") or item.findtext("alert") or "Untitled alert").strip()
        risk = (item.findtext("riskdesc") or "").split(" ")[0].strip() or "Unknown"
        desc = (item.findtext("desc") or "").strip()
        solution = (item.findtext("solution") or "").strip()
        instances = item.findall(".//instance")
        if instances:
            urls = sorted({(i.findtext("uri") or "").strip() for i in instances if i.findtext("uri")})
            method = (instances[0].findtext("method") or "").strip()
            evidence = "\n".join(sorted({
                (i.findtext("evidence") or "").strip() for i in instances
                if i.findtext("evidence")}))
        else:
            urls, method, evidence = [], "", (item.findtext("evidence") or "").strip()
        url = "\n".join(urls) if urls else ""
        return DraftData(
            source="zap", title=name, risk=risk, method=method, url=url,
            description=desc, evidence=evidence, solution=solution,
            dedup_key=_dedup_key("zap", name, url or "no-url"))

    if sites:
        for site in sites:
            site_host = (site.get("host") or "").lower()
            for item in site.findall(".//alertitem"):
                draft = _emit(item, site_host)
                if draft:
                    drafts.append(draft)
    else:
        # Older/simpler exports with no <site> wrapper: nothing to filter by.
        for item in alertitems:
            draft = _emit(item, "")
            if draft:
                drafts.append(draft)
    return drafts, skipped_hosts


# ---- ZAP "Save XML Message" (one <Message> per file: a request or a
# response, saved individually from ZAP's Import/Export add-on, right-click a
# message -> Save XML Message). This is a ZAP format, not a Burp one: Burp's
# own single/multi-item export uses <items><item>, handled below. -----------

def _decode_zap_message(data: bytes) -> tuple[str, str]:
    """Returns (headers_text, body_text) from one ZAP 'Save XML Message' export."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ImportError_(f"That file is not valid XML ({exc}).")
    if root.tag != "Message":
        raise ImportError_(
            "That does not look like a ZAP saved-message export. In ZAP, "
            "right-click a message in the History tab and choose "
            "'Save XML Message' (needs the Import/Export add-on).")
    headers_el, body_el = root.find("Headers"), root.find("Body")
    headers_raw = (headers_el.text or "") if headers_el is not None else ""
    body_raw = (body_el.text or "") if body_el is not None else ""
    headers = base64.b64decode(headers_raw).decode("utf-8", "replace") if headers_raw.strip() else ""
    body = base64.b64decode(body_raw).decode("utf-8", "replace") if body_raw.strip() else ""
    return headers, body


def parse_burp_items(data: bytes, scope_hosts: set[str] | None = None
                     ) -> tuple[list[DraftData], dict[str, int]]:
    """Burp's combined export: <items burpVersion="..."><item>...</item>...</items>,
    produced by selecting one or more rows in Proxy > HTTP history and choosing
    'Save items'. Each <item> already holds both the request and the response,
    base64-encoded, so unlike the single-'Message' export this needs no pairing.
    Returns (drafts, skipped_hosts); scope_hosts=None/empty disables filtering."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ImportError_(f"That file is not valid XML ({exc}).")
    if root.tag != "items":
        raise ImportError_(
            "That does not look like a Burp 'Save items' export. In Burp, "
            "select one or more rows in Proxy > HTTP history, right-click, "
            "and choose 'Save items'.")
    items = root.findall("item")
    if not items:
        raise ImportError_("That Burp export has no items in it.")
    drafts: list[DraftData] = []
    skipped_hosts: dict[str, int] = {}
    for item in items:
        host = (item.findtext("host") or "").strip().lower()
        if scope_hosts and not _host_in_scope(host, scope_hosts):
            skipped_hosts[host] = skipped_hosts.get(host, 0) + 1
            continue
        method = (item.findtext("method") or "").strip()
        url = (item.findtext("url") or "").strip()
        req_el, resp_el = item.find("request"), item.find("response")

        def _text(el) -> str:
            if el is None or not (el.text or "").strip():
                return ""
            if (el.get("base64") or "").lower() == "true":
                return base64.b64decode(el.text).decode("utf-8", "replace")
            return el.text

        raw_request = _text(req_el)
        raw_response = _text(resp_el)
        status = (item.findtext("status") or "").strip()
        if status:
            raw_response = f"HTTP status: {status}\n{raw_response}".strip()
        body = raw_request.split("\n\n", 1)[-1] if "\n\n" in raw_request else ""
        drafts.append(DraftData(
            source="burp", title=f"{method} {url}".strip() or "Imported Burp request",
            method=method, url=url, raw_request=raw_request, raw_response=raw_response,
            description="Imported from Burp Suite. No automatic vulnerability "
                         "classification: Burp Community has no built-in scanner, "
                         "so review the request/response and classify it yourself "
                         "when promoting this to a finding.",
            dedup_key=_dedup_key("burp", method, url, body)))
    return drafts, skipped_hosts


def parse_zap_message_pair(request_xml: bytes, response_xml: bytes | None,
                           scope_hosts: set[str] | None = None
                           ) -> tuple[DraftData | None, dict[str, int]]:
    """request_xml is required (a ZAP 'Save XML Message' export of the request).
    response_xml is optional, since you may only have saved the request.
    Returns (draft_or_None, skipped_hosts): draft is None when the request's
    Host header is outside scope_hosts (and scope_hosts is non-empty)."""
    req_headers, req_body = _decode_zap_message(request_xml)
    if not req_headers.strip():
        raise ImportError_(
            "That request file is empty. In ZAP, make sure you right-click the "
            "actual message row in the History tab (not an empty editor pane) "
            "before choosing 'Save XML Message'.")
    first_line = req_headers.splitlines()[0] if req_headers.splitlines() else ""
    parts = first_line.split(" ")
    method = parts[0] if parts else ""
    url = parts[1] if len(parts) > 1 else ""
    host = ""
    for line in req_headers.splitlines():
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    if url.startswith("/") and host:
        url = f"http://{host}{url}"

    if scope_hosts and not _host_in_scope(host, scope_hosts):
        return None, {host.lower(): 1}

    raw_response = ""
    if response_xml is not None:
        resp_headers, resp_body = _decode_zap_message(response_xml)
        raw_response = (resp_headers + "\n" + resp_body).strip()

    raw_request = (req_headers + "\n" + req_body).strip()
    dedup = _dedup_key("zap-message", method, url, req_body)
    draft = DraftData(
        source="zap", title=f"{method} {url}".strip() or "Imported ZAP message",
        method=method, url=url, raw_request=raw_request, raw_response=raw_response,
        description="Imported from a ZAP saved message. This is a single "
                     "captured request/response, not an automated scan "
                     "finding, so classify it yourself when promoting it to "
                     "a finding.",
        dedup_key=dedup)
    return draft, {}
