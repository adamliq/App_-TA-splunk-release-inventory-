"""Security advisory discovery, bulletin parsing and applicability rules.

* RSS is used for discovery; the archive bootstraps history.
* XML is parsed only after rejecting DTDs and entity declarations, so no
  external entity or entity expansion can occur.
* One rule is stored per advisory, affected product, platform constraint and
  version range.  UF applicability must be explicit; anything ambiguous or
  unparsed becomes a ``needs_review`` record instead of a rule.
"""

import hashlib
import re
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat

try:
    from urllib.parse import urljoin, urlsplit, urlunsplit
except ImportError:  # pragma: no cover
    raise

from . import PRODUCT, htmlblocks, versions
from .events import canonical_json, record_hash

ADVISORY_HOST = "advisory.splunk.com"
ADVISORY_ID_RE = re.compile(r"\b(SVD-\d{4}-\d{4})\b")
ADVISORY_PATH_RE = re.compile(r"^/advisories/(SVD-\d{4}-\d{4})/?$")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
VERSION_TOKEN = r"[0-9]+(?:\.[0-9]+){1,3}"

# Vendor spellings seen live: "Splunk Universal Forwarder", "Universal
# Forwarders", "Splunk/UniversalForwarder for Windows".
UF_RE = re.compile(r"universal\s*forwarders?", re.I)
FORWARDER_RE = re.compile(r"forwarder", re.I)
HEAVY_FORWARDER_RE = re.compile(r"(?:heavy|stream|edge|intermediate)\s+forwarder", re.I)
# Bare container image name, e.g. "splunk/universalforwarder" (Docker Hub).
CONTAINER_PRODUCT_RE = re.compile(r"^\s*splunk/universalforwarder(?::\S+)?\s*$", re.I)
CONTAINER_CONTEXT_RE = re.compile(r"docker|container image|\bimage\b", re.I)
INFORMATIONAL_TITLE_RE = re.compile(r"advance notice|notice of publication", re.I)
STATUS_UNAFFECTED_RE = re.compile(r"^\s*(?:unaffected|not affected|not applicable)\b", re.I)
UNAFFECTED_HEADING_RE = re.compile(r"\bunaffected\b|\bnot\s+affected\b", re.I)
INVESTIGATION_HEADING_RE = re.compile(r"investigat|under review|being evaluated", re.I)
PLATFORM_WORDS = (
    ("windows", re.compile(r"\bwindows\b", re.I)),
    ("linux", re.compile(r"\blinux\b", re.I)),
    ("macos", re.compile(r"\bmac\s?os\b|\bos\s?x\b|\bdarwin\b", re.I)),
    ("solaris", re.compile(r"\bsolaris\b", re.I)),
    ("aix", re.compile(r"\baix\b", re.I)),
    ("freebsd", re.compile(r"\bfreebsd\b", re.I)),
)


class AdvisoryError(Exception):
    def __init__(self, code, message=""):
        Exception.__init__(self, message or code)
        self.code = code


# --------------------------------------------------------------------------
# Safe XML / RSS
# --------------------------------------------------------------------------

_DTD_RE = re.compile(br"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)", re.I)


class _DtdFound(Exception):
    pass


def _reject_dtd(*_args):
    raise _DtdFound()


def safe_fromstring(data):
    """Parse XML, rejecting any DTD or entity declaration.

    The byte regex is a cheap first check.  It cannot see declarations in a
    non-ASCII-compatible encoding (UTF-16/32), so a pre-pass with expat, which
    decodes the document itself, rejects a DOCTYPE in any encoding before
    anything is expanded.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    if _DTD_RE.search(data):
        raise AdvisoryError("xml_dtd_rejected", "DTD or entity declaration present")
    probe = expat.ParserCreate()
    probe.StartDoctypeDeclHandler = _reject_dtd
    probe.EntityDeclHandler = _reject_dtd
    probe.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        probe.Parse(data, True)
    except _DtdFound:
        raise AdvisoryError("xml_dtd_rejected", "DTD or entity declaration present")
    except expat.ExpatError as exc:
        raise AdvisoryError("malformed_feed", str(exc))
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise AdvisoryError("malformed_feed", str(exc))


def normalise_advisory_url(raw, base="https://%s/" % ADVISORY_HOST):
    """Return canonical https://advisory.splunk.com/advisories/SVD-... or None."""
    if not raw:
        return None
    try:
        parts = urlsplit(urljoin(base, raw.strip()))
    except ValueError:
        return None
    if parts.scheme != "https" or (parts.hostname or "").lower() != ADVISORY_HOST:
        return None
    if parts.username or parts.password:
        return None
    m = ADVISORY_PATH_RE.match(parts.path)
    if not m:
        return None
    return urlunsplit(("https", ADVISORY_HOST, "/advisories/%s" % m.group(1), "", ""))


def parse_feed(data):
    """Return a list of {advisory_id, url, title, published_raw}."""
    root = safe_fromstring(data)
    tag = root.tag.split("}")[-1].lower()
    items = []
    if tag == "rss":
        channel = root.find("channel")
        if channel is None:
            raise AdvisoryError("malformed_feed", "rss without channel")
        for item in channel.findall("item"):
            link = (item.findtext("link") or item.findtext("guid") or "").strip()
            items.append((link, item.findtext("title") or "", item.findtext("pubDate") or ""))
    elif tag == "feed":  # Atom, tolerated
        ns = "{http://www.w3.org/2005/Atom}"
        for entry in root.findall(ns + "entry"):
            link_el = entry.find(ns + "link")
            link = link_el.get("href") if link_el is not None else ""
            items.append((link, entry.findtext(ns + "title") or "",
                          entry.findtext(ns + "updated") or entry.findtext(ns + "published") or ""))
    else:
        raise AdvisoryError("malformed_feed", "unexpected root element %s" % tag)
    out = []
    seen = set()
    for link, title, published in items:
        url = normalise_advisory_url(link)
        if url is None or url in seen:
            continue
        seen.add(url)
        out.append({
            "advisory_id": url.rsplit("/", 1)[-1],
            "url": url,
            "title": htmlblocks.clean(title),
            "published_raw": published.strip(),
        })
    return out


def parse_archive_page(html_text, page_url):
    """Return (bulletin_urls, next_page_url_or_None) from an archive listing."""
    _blocks, links = htmlblocks.parse(html_text)
    urls = []
    seen = set()
    next_url = None
    for href, text in links:
        url = normalise_advisory_url(href, base=page_url)
        if url and url not in seen:
            seen.add(url)
            urls.append(url)
        elif href and text.strip().lower() in ("next", "next page", "\u203a", "\u00bb", "older"):
            candidate = urljoin(page_url, href)
            parts = urlsplit(candidate)
            if parts.scheme == "https" and (parts.hostname or "").lower() == ADVISORY_HOST:
                next_url = urlunsplit(("https", ADVISORY_HOST, parts.path, parts.query, ""))
    return urls, next_url


# --------------------------------------------------------------------------
# Version ranges
# --------------------------------------------------------------------------

class Range(object):
    def __init__(self, lower=None, lower_inclusive=True, upper=None, upper_inclusive=True):
        # Branch-style bounds ("before 9.0") are padded to "9.0.0".
        lower, upper = _pad(lower), _pad(upper)
        self.lower = lower
        self.lower_inclusive = lower_inclusive
        self.upper = upper
        self.upper_inclusive = upper_inclusive

    def contains(self, version):
        v = versions.sort_tuple(version)
        if self.lower is not None:
            lo = versions.sort_tuple(self.lower)
            if v < lo or (v == lo and not self.lower_inclusive):
                return False
        if self.upper is not None:
            hi = versions.sort_tuple(self.upper)
            if v > hi or (v == hi and not self.upper_inclusive):
                return False
        return True

    def as_dict(self):
        return {
            "lower": self.lower,
            "lower_inclusive": self.lower_inclusive if self.lower is not None else None,
            "upper": self.upper,
            "upper_inclusive": self.upper_inclusive if self.upper is not None else None,
            "lower_sort_key": _key(self.lower),
            "upper_sort_key": _key(self.upper),
        }


def _key(v):
    return versions.sort_key(_pad(v)) if v else None


def _pad(v):
    """Branch-style bounds such as ``9.2`` become ``9.2.0``."""
    if v and v.count(".") == 1:
        return v + ".0"
    return v


_V = r"(" + VERSION_TOKEN + r")"
RANGE_PATTERNS = (
    (re.compile(r"^" + _V + r"\s*(?:to|through|thru|\u2013|\u2014|-)\s*" + _V + r"$", re.I),
     lambda m: Range(m.group(1), True, m.group(2), True)),
    (re.compile(r"^(?:(?:all\s+)?versions?\s+)?(?:below|before|prior to|lower than|earlier than|less than|<)\s*" + _V + r"$", re.I),
     lambda m: Range(None, True, m.group(1), False)),
    (re.compile(r"^(?:<=|\u2264)\s*" + _V + r"$", re.I),
     lambda m: Range(None, True, m.group(1), True)),
    (re.compile(r"^" + _V + r"\s*(?:and|or)\s*(?:below|earlier|lower|older|prior)$", re.I),
     lambda m: Range(None, True, m.group(1), True)),
    (re.compile(r"^(?:>=|\u2265)\s*" + _V + r"$", re.I),
     lambda m: Range(m.group(1), True, None, True)),
    (re.compile(r"^" + _V + r"\s*(?:and|or)\s*(?:above|later|higher|newer)$", re.I),
     lambda m: Range(m.group(1), True, None, True)),
    (re.compile(r"^" + _V + r"$"), lambda m: Range(m.group(1), True, m.group(1), True)),
)
EXCLUSION_RE = re.compile(r"\(?\s*(?:except|excluding|not including|not)\s+(" + VERSION_TOKEN +
                          r"(?:\s*(?:,|and|or)\s*" + VERSION_TOKEN + r")*)\s*\)?", re.I)
NOT_AFFECTED_RE = re.compile(r"^(?:-|\u2014|\u2013|n/?a|none|not affected|not applicable)$", re.I)


def parse_affected(text):
    """Return (ranges, excluded_versions, problem).

    ``problem`` is a string when the text cannot be parsed confidently.
    An empty range list with no problem means "explicitly not affected".
    """
    raw = htmlblocks.clean(text)
    if NOT_AFFECTED_RE.match(raw):
        return [], [], None
    excluded = []
    for m in EXCLUSION_RE.finditer(raw):
        excluded.extend(re.findall(VERSION_TOKEN, m.group(1)))
    body = EXCLUSION_RE.sub("", raw)
    pieces = [p.strip() for p in re.split(r"[;,\n]|\s+and\s+(?=[0-9<>]|(?:below|before)\s+[0-9])", body) if p.strip()]
    ranges = []
    for piece in pieces:
        piece = piece.strip().rstrip(".")
        for pattern, build in RANGE_PATTERNS:
            m = pattern.match(piece)
            if m:
                rng = build(m)
                ranges.append(rng)
                break
        else:
            return [], excluded, "unparsed_range:%s" % piece[:80]
    for rng in ranges:
        for v in (rng.lower, rng.upper):
            if v is not None and not versions.is_version(_pad(v)):
                return [], excluded, "invalid_version_in_range"
        if rng.lower and rng.upper and versions.compare(_pad(rng.lower), _pad(rng.upper)) > 0:
            return [], excluded, "inverted_range"
    if not ranges:
        return [], excluded, "empty_range"
    return ranges, excluded, None


def first_version(text):
    m = re.search(VERSION_TOKEN, text or "")
    return _pad(m.group(0)) if m else None


# --------------------------------------------------------------------------
# Bulletin parsing
# --------------------------------------------------------------------------

AFFECTED_HEADER_PATTERNS = {
    "product": re.compile(r"^\s*product", re.I),
    "base_version": re.compile(r"base version|branch", re.I),
    "affected": re.compile(r"affected", re.I),
    "fixed": re.compile(r"fix(?:ed)? version|fixed in|fix", re.I),
    "platform": re.compile(r"platform|operating system|\bos\b", re.I),
    "component": re.compile(r"component", re.I),
}


def _field_after(label_re, blocks):
    for block in blocks:
        if block.kind != "para":
            continue
        m = label_re.search(block.text)
        if m:
            return htmlblocks.clean(block.text[m.end():]).lstrip(":").strip()
    return None


def _platforms_in(text):
    return sorted(set(name for name, rx in PLATFORM_WORDS if rx.search(text or "")))


def parse_bulletin(html_text, url):
    """Parse one bulletin into a revision dict with rules and review records."""
    blocks, _links = htmlblocks.parse(html_text)
    all_text = " ".join(b.text for b in blocks if b.kind in ("para", "heading", "title"))
    m = ADVISORY_ID_RE.search(url) or ADVISORY_ID_RE.search(all_text)
    if not m:
        raise AdvisoryError("bulletin_id_missing")
    advisory_id = m.group(1)
    title = ""
    for b in blocks:
        if b.kind == "heading" and b.level in (1, 2):
            title = b.text
            break
    published = _field_after(re.compile(r"^\s*published(?: date| on)?\s*:?", re.I), blocks)
    revised = _field_after(re.compile(r"^\s*(?:last )?update[d]?(?: date| on)?\s*:?", re.I), blocks)
    cvss_line = _field_after(re.compile(r"^\s*(?:highest\s+)?CVSS\s*v?\s*\d(?:\.\d)?\s*(?:base\s*)?score\s*:?", re.I), blocks) or ""
    cvss_ver_m = re.search(r"CVSS\s*v?\s*(\d(?:\.\d)?)", all_text, re.I)
    score_m = re.search(r"(\d{1,2}\.\d)", cvss_line)
    # Severity only from the CVSS line: the first severity word anywhere on the
    # page ("... a low-privileged user ...") is not the advisory's severity.
    severity_m = re.search(r"\b(critical|high|medium|low|informational|none)\b", cvss_line, re.I)
    vector_m = re.search(r"\bCVSS:\d\.\d/[A-Z:/]+", all_text)

    header_info = {
        "advisory_id": advisory_id,
        "title": title,
        "published_raw": published,
        "revised_raw": revised,
        "cves": sorted(set(CVE_RE.findall(all_text + " " + " ".join(
            " ".join(" ".join(r) for r in b.rows) for b in blocks if b.kind == "table")))),
        "cvss_version": cvss_ver_m.group(1) if cvss_ver_m else None,
        "cvss_score": float(score_m.group(1)) if score_m else None,
        "cvss_vector": vector_m.group(0) if vector_m else None,
        "severity": severity_m.group(1).lower() if severity_m else None,
        "source_url": url,
    }

    rules = []
    reviews = []
    affected_tables = 0
    uf_mentioned = bool(UF_RE.search(all_text))
    body_platforms = _platforms_in(all_text)
    unrecognised = []
    for table, heading, _notes in htmlblocks.tables_with_context(blocks):
        header = table.header or (table.rows[0] if table.rows else [])
        rows = table.rows if table.header else table.rows[1:]
        cols = {}
        for idx, h in enumerate(header):
            for name, rx in AFFECTED_HEADER_PATTERNS.items():
                if name not in cols and rx.search(h or ""):
                    cols[name] = idx
                    break
        if "product" not in cols or "affected" not in cols:
            uf_rows = [r for r in rows if UF_RE.search(" ".join(r))]
            if not uf_rows:
                continue
            status_idx = next((i for i, h in enumerate(header) if re.search(r"^\s*status", h or "", re.I)), None)
            if status_idx is not None:
                for r in uf_rows:
                    status = r[status_idx] if status_idx < len(r) else ""
                    if STATUS_UNAFFECTED_RE.match(status):
                        header_info["uf_unaffected_statement"] = True
                    else:
                        reviews.append(_review(advisory_id, "status_without_versions:%s" % status, " | ".join(r)))
                continue
            if UNAFFECTED_HEADING_RE.search(heading or ""):
                # Vendor explicitly lists UF as unaffected.
                header_info["uf_unaffected_statement"] = True
            elif INVESTIGATION_HEADING_RE.search(heading or ""):
                reviews.append(_review(advisory_id, "under_investigation", heading))
            else:
                # e.g. third-party package tables.  Only a concern when no
                # recognised affected-products table exists (checked below).
                unrecognised.append(" | ".join(header))
            continue
        affected_tables += 1
        for row in rows:
            def cell(name):
                i = cols.get(name)
                return row[i] if i is not None and i < len(row) else ""
            product_cell = cell("product")
            base_cell = cell("base_version").strip()
            base = versions.normalise_branch(base_cell.split()[0]) if base_cell else None
            if not UF_RE.search(product_cell):
                # Other products (Enterprise, Cloud, apps...) never establish
                # UF exposure.  A row that mentions a forwarder without saying
                # Universal Forwarder is ambiguous and needs review.
                if FORWARDER_RE.search(product_cell) and not HEAVY_FORWARDER_RE.search(product_cell):
                    reviews.append(_review(advisory_id, "ambiguous_product", product_cell, base))
                continue
            if UNAFFECTED_HEADING_RE.search(heading or ""):
                header_info["uf_unaffected_statement"] = True
                continue
            affected_text = cell("affected")
            if CONTAINER_PRODUCT_RE.match(product_cell) and CONTAINER_CONTEXT_RE.search(all_text):
                # Container image tags cannot be mapped to host installs.
                reviews.append(_review(advisory_id, "container_image", "%s | %s" % (product_cell, affected_text), base))
                continue
            platform_text = " ".join([product_cell, cell("platform"), cell("component")])
            platforms = _platforms_in(platform_text)
            platform_evidence = "table" if platforms else None
            if not platforms:
                if body_platforms:
                    reviews.append(_review(
                        advisory_id,
                        "platform_ambiguous:body mentions %s but the row states no platform" % ",".join(body_platforms),
                        "%s | %s" % (product_cell, affected_text), base))
                    continue
                platforms = ["any"]
                platform_evidence = "none_stated"
            try:
                ranges, excluded, problem = parse_affected(affected_text)
                fixed = first_version(cell("fixed"))
                excluded_versions = sorted(set(_pad(v) for v in excluded))
                excluded_keys = sorted(set(_key(v) for v in excluded))
                fixed_key = _key(fixed)
                for rng in ranges:
                    rng.as_dict()
            except versions.VersionError:
                # Out-of-range components (e.g. a date-like build number): never
                # guess, and never let one cell abort the bulletin.
                ranges, excluded, problem = [], [], "invalid_version_in_range"
            if problem:
                reviews.append(_review(advisory_id, problem, affected_text, base))
                continue
            if not ranges:
                continue  # explicitly not affected
            if base:
                for rng in ranges:
                    if rng.lower is None:
                        # Vendor tables list one row per base version: an
                        # open lower bound applies within that branch only.
                        rng.lower, rng.lower_inclusive = base + ".0", True
                        rng.lower_from_base = True
            for platform in platforms:
                for rng in ranges:
                    rule = {
                        "product": PRODUCT,
                        "product_raw": product_cell,
                        "platform": platform,
                        "platform_evidence": platform_evidence,
                        "branch": base or _branch_for(rng),
                        "affected_text": affected_text,
                        "excluded_versions": excluded_versions,
                        "excluded_sort_keys": excluded_keys,
                        "fixed_version": fixed,
                        "fixed_version_raw": cell("fixed"),
                        "fixed_sort_key": fixed_key,
                    }
                    rule.update(rng.as_dict())
                    rule["lower_bound_source"] = "base_version" if getattr(rng, "lower_from_base", False) else (
                        "vendor_text" if rng.lower is not None else None)
                    rules.append(rule)
    if affected_tables == 0:
        for header_text in unrecognised:
            reviews.append(_review(advisory_id, "unrecognised_table", header_text))
    informational = bool(INFORMATIONAL_TITLE_RE.search(title or ""))
    header_info["informational"] = informational
    if (uf_mentioned and affected_tables == 0 and not reviews and not informational
            and not header_info.get("uf_unaffected_statement")):
        reviews.append(_review(advisory_id, "uf_mentioned_without_affected_table", header_info["title"]))

    norm = {"header": header_info, "rules": rules, "reviews": reviews}
    revision_hash = hashlib.sha256(canonical_json(norm).encode("utf-8")).hexdigest()
    header_info["revision_hash"] = revision_hash
    header_info["revision_id"] = "%s:%s" % (advisory_id, revision_hash[:16])
    for rule in rules:
        rule.update(_rule_common(header_info))
        rule["rule_status"] = "active"
        rule["record_id"] = record_hash(rule, (
            "advisory_id", "revision_id", "product", "platform", "branch",
            "lower", "lower_inclusive", "upper", "upper_inclusive", "excluded_versions"))
    for review in reviews:
        review.update(_rule_common(header_info))
        review["rule_status"] = "needs_review"
        review["record_id"] = record_hash(review, ("advisory_id", "revision_id", "review_reason", "original_text"))
    header_info["rule_count"] = len(rules)
    header_info["review_count"] = len(reviews)
    # True: explicit UF rules; None: UF may apply but needs review; False: no UF scope.
    header_info.setdefault("uf_unaffected_statement", False)
    header_info["uf_applicable"] = True if rules else (None if reviews else False)
    return header_info, rules, reviews


def _branch_for(rng):
    v = rng.upper or rng.lower
    try:
        return versions.branch_of(_pad(v)) if v else None
    except versions.VersionError:
        return None


def _review(advisory_id, reason, original, branch=None):
    code, _sep, detail = reason.partition(":")
    return {
        "advisory_id": advisory_id,
        "product": PRODUCT,
        "branch": branch,  # None: applies to every branch until reviewed
        "review_reason": code,
        "review_detail": detail or None,
        "original_text": htmlblocks.clean(original or "")[:500],
    }


def _rule_common(header):
    keys = ("advisory_id", "title", "published_raw", "revised_raw", "cves", "cvss_version",
            "cvss_score", "cvss_vector", "severity", "source_url", "revision_id", "revision_hash")
    return dict((k, header.get(k)) for k in keys)


# --------------------------------------------------------------------------
# Matching (reference implementation; mirrored in SPL)
# --------------------------------------------------------------------------

def rule_matches(rule, installed_version, installed_os=None):
    """Return True, False or None (unknown)."""
    if rule.get("rule_status") != "active":
        return None
    try:
        v = versions.sort_tuple(installed_version)
    except versions.VersionError:
        return None
    rng = Range(rule.get("lower"), bool(rule.get("lower_inclusive", True)),
                rule.get("upper"), bool(rule.get("upper_inclusive", True)))
    if not rng.contains(installed_version):
        return False
    for ex in rule.get("excluded_versions") or []:
        if versions.sort_tuple(ex) == v:
            return False
    platform = rule.get("platform") or "any"
    if platform != "any":
        if not installed_os:
            return None
        if installed_os != platform:
            return False
    return True
