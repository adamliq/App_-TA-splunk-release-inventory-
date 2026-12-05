"""Software support policy parsing and support-phase evaluation.

Only tables explicitly scoped to the Universal Forwarder are used.  Columns
are identified by heading text.  General availability, end of normal response
targets and final end of support are kept separate.  An Enterprise end date
is never substituted for a UF date; missing dates stay ``None``; no dates are
estimated.
"""

import datetime
import re

from . import PRODUCT, htmlblocks, versions
from .events import record_hash

UF_SCOPE_RE = re.compile(r"universal\s+forwarder|\bUF\b", re.I)
ENTERPRISE_ONLY_RE = re.compile(r"splunk\s+enterprise(?!.*universal\s+forwarder)", re.I)

# Column synonyms, checked in this order for each header cell.
COLUMN_PATTERNS = (
    ("product", re.compile(r"^\s*product\b", re.I)),
    ("final_support_end", re.compile(
        r"\bp3\b|end of (?:p3|priority\s*3)|final end|end of life|\beol\b|end of all support|"
        r"end of extended|extended support end", re.I)),
    ("normal_support_end", re.compile(
        r"end of normal|normal response|end of support|end of standard|"
        r"end of (?:p1|priority\s*1)|support end", re.I)),
    ("ga_date", re.compile(r"general availability|\bga\b|release date|availability date|released", re.I)),
    ("version", re.compile(r"version|release|branch", re.I)),
)

FOOTNOTE_MARK_RE = re.compile(r"(\*+|[†‡§]|[¹²³⁰-⁹]+|\(\d\))")
ORDINAL_RE = re.compile(r"(\d{1,2})(st|nd|rd|th)\b", re.I)
NULL_RE = re.compile(r"^(?:n/?a|tbd|tba|-|—|–|none|not applicable|)$", re.I)

DATE_FORMATS = (
    "%Y-%m-%d",
    "%B %d, %Y",
    "%b %d, %Y",
    "%B %d %Y",
    "%b %d %Y",
    "%d %B %Y",
    "%d %b %Y",
    "%b. %d, %Y",
    "%m/%d/%Y",  # US vendor convention; recorded in date_format evidence
)


class LifecycleError(Exception):
    def __init__(self, code, message=""):
        Exception.__init__(self, message or code)
        self.code = code


def parse_date(text):
    """Return (iso_date or None, note or None, format or None)."""
    raw = htmlblocks.clean(text)
    stripped = FOOTNOTE_MARK_RE.sub("", raw).strip()
    stripped = ORDINAL_RE.sub(r"\1", stripped).strip().rstrip(".")
    if NULL_RE.match(stripped):
        return None, None, None
    for fmt in DATE_FORMATS:
        try:
            d = datetime.datetime.strptime(stripped, fmt).date()
            return d.isoformat(), None, fmt
        except ValueError:
            continue
    # Look for an embedded date (e.g. "Extended to June 30, 2026").
    m = re.search(r"([A-Z][a-z]+\.? \d{1,2},? \d{4}|\d{4}-\d{2}-\d{2}|\d{1,2} [A-Z][a-z]+ \d{4})", stripped)
    if m:
        # Try the formats directly: recursing would loop forever when the
        # match is the whole (unparseable) cell, e.g. "June 31, 2026".
        candidate = re.sub(r"\bSept\b", "Sep", m.group(1)).replace(". ", " ")
        for fmt in DATE_FORMATS:
            try:
                d = datetime.datetime.strptime(candidate, fmt).date()
                return d.isoformat(), raw, fmt
            except ValueError:
                continue
    return None, raw, None


def _map_columns(header):
    mapping = {}
    for idx, cell in enumerate(header):
        for name, pattern in COLUMN_PATTERNS:
            if pattern.search(cell or ""):
                if name not in mapping:
                    mapping[name] = idx
                break
    return mapping


def _is_uf_table(table, heading, header):
    context = " ".join([heading or "", table.text or ""])
    if UF_SCOPE_RE.search(context):
        return True
    return any(UF_SCOPE_RE.search(h or "") for h in header)


def parse_policy(html_text, timezone_name="UTC"):
    """Return (records, evidence).  Raises LifecycleError when UF scope is absent."""
    blocks, _links = htmlblocks.parse(html_text)
    records = []
    evidence = {"tables_seen": 0, "uf_tables": 0, "rows_skipped": 0, "headings": []}
    for table, heading, notes in htmlblocks.tables_with_context(blocks):
        evidence["tables_seen"] += 1
        header = table.header or (table.rows[0] if table.rows else [])
        rows = table.rows if table.header else table.rows[1:]
        has_product_col = any(re.match(r"^\s*product\b", h or "", re.I) for h in header)
        if not has_product_col and not _is_uf_table(table, heading, header):
            continue
        mapping = _map_columns(header)
        if "version" not in mapping:
            continue
        if not ("normal_support_end" in mapping or "final_support_end" in mapping):
            continue
        table_scoped = _is_uf_table(table, heading, header)
        uf_rows = 0
        footnotes = [n for n in notes if FOOTNOTE_MARK_RE.match(n) or n.lower().startswith(("note", "exception"))]
        for row in rows:
            if has_product_col and not table_scoped:
                product_cell = row[mapping["product"]] if mapping.get("product", 99) < len(row) else ""
                if not UF_SCOPE_RE.search(product_cell):
                    continue
            rec = _row_to_record(row, mapping, header, heading, footnotes, timezone_name)
            if rec is None:
                evidence["rows_skipped"] += 1
                continue
            records.append(rec)
            uf_rows += 1
        if uf_rows:
            evidence["uf_tables"] += 1
            evidence["headings"].append(heading)
    if not records:
        raise LifecycleError("uf_scope_not_found", "no Universal Forwarder lifecycle table found")
    # Duplicate branches must not silently overwrite each other.
    seen = {}
    for rec in records:
        if rec["branch"] in seen:
            raise LifecycleError("duplicate_branch", "branch %s listed twice" % rec["branch"])
        seen[rec["branch"]] = rec
    return records, evidence


def _cell(row, mapping, name):
    idx = mapping.get(name)
    if idx is None or idx >= len(row):
        return None
    return row[idx]


def _row_to_record(row, mapping, header, heading, footnotes, timezone_name):
    version_cell = _cell(row, mapping, "version") or ""
    version_clean = FOOTNOTE_MARK_RE.sub("", version_cell).strip()
    branch = versions.normalise_branch(version_clean.split()[0] if version_clean else "")
    if branch is None:
        return None
    rec = {
        "product": PRODUCT,
        "branch": branch,
        "version_label_raw": version_cell,
        "ga_date": None,
        "normal_support_end": None,
        "final_support_end": None,
        "exceptions": [],
        "date_formats": [],
        "calendar_timezone": timezone_name,
        "support_scope": "product_branch_only",
        "evidence": {
            "table_heading": heading,
            "column_headings": header,
            "row_cells": row,
            "footnotes": footnotes,
        },
    }
    for field in ("ga_date", "normal_support_end", "final_support_end"):
        raw = _cell(row, mapping, field)
        if raw is None:
            continue
        iso, note, fmt = parse_date(raw)
        rec[field] = iso
        if fmt and fmt not in rec["date_formats"]:
            rec["date_formats"].append(fmt)
        if note or FOOTNOTE_MARK_RE.search(raw or ""):
            rec["exceptions"].append({"field": field, "raw": raw})
    if FOOTNOTE_MARK_RE.search(version_cell):
        rec["exceptions"].append({"field": "version", "raw": version_cell})
    if rec["exceptions"] and footnotes:
        rec["exception_notes"] = footnotes
    rec["p3_only"] = bool(rec["normal_support_end"] and rec["final_support_end"]
                          and rec["final_support_end"] > rec["normal_support_end"])
    rec["record_id"] = record_hash(rec, ("product", "branch"))
    return rec


# --------------------------------------------------------------------------
# Phase evaluation (reference implementation; mirrored by SPL macros).
# --------------------------------------------------------------------------

PHASE_NORMAL = "normal"
PHASE_P3 = "p3_only"
PHASE_EXPIRED = "expired"
PHASE_UNKNOWN = "unknown"


def local_date(epoch, tz_offset_minutes=0):
    """Calendar date for ``epoch`` in a fixed-offset timezone.

    Embedded Python may lack zoneinfo data, so the calendar timezone is a
    documented configurable fixed offset (default UTC).
    """
    utc = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    return (utc + datetime.timedelta(minutes=tz_offset_minutes)).date()


def support_phase(record, today):
    """Deadlines are inclusive: support lasts through the stated end date."""
    if record is None:
        return PHASE_UNKNOWN, None
    today_s = today.isoformat()
    normal = record.get("normal_support_end")
    final = record.get("final_support_end")
    if final and today_s > final:
        return PHASE_EXPIRED, _days(today, final)
    if normal and today_s <= normal:
        return PHASE_NORMAL, _days(today, final or normal)
    if normal and final and normal < today_s <= final:
        return PHASE_P3, _days(today, final)
    if normal and not final and today_s > normal:
        # Past normal response targets, final date unpublished.
        return PHASE_UNKNOWN, None
    return PHASE_UNKNOWN, None


def _days(today, iso):
    if not iso:
        return None
    end = datetime.date(*[int(x) for x in iso.split("-")])
    return (end - today).days


def support_warning(days_to_expiry, thresholds=(90, 60, 30)):
    if days_to_expiry is None:
        return None
    if days_to_expiry < 0:
        return "expired"
    for t in sorted(thresholds):
        if days_to_expiry <= t:
            return "within_%d_days" % t
    return None
