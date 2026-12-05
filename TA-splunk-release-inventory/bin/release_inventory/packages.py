"""UF download page parsing.

Pages are treated as untrusted, changeable HTML.  Candidate URLs are
collected from every attribute value and from visible text (the pages show
``wget`` commands), entity/escape decoded, normalised, and accepted only when
the parsed host is exactly ``download.splunk.com`` over HTTPS.  Page content
is never executed and package links are never followed.
"""

import re
from html.parser import HTMLParser

try:  # Python 3
    from urllib.parse import urlsplit, urlunsplit
except ImportError:  # pragma: no cover
    raise

from . import PRODUCT, versions
from .events import record_hash

DOWNLOAD_HOST = "download.splunk.com"

PATH_RE = re.compile(
    r"^/products/universalforwarder/releases/"
    r"(?P<version>[0-9]+(?:[.][0-9]+){2,3})/"
    r"(?P<os>[^/]+)/"
    r"(?P<filename>splunkforwarder-[^/]+)$"
)

# Longest suffix first.  Values are the normalised package_type.
PACKAGE_SUFFIXES = (
    (".tar.gz", "tgz"),
    (".tar.z", "tar.Z"),
    (".tgz", "tgz"),
    (".txz", "txz"),
    (".rpm", "rpm"),
    (".deb", "deb"),
    (".msi", "msi"),
    (".dmg", "dmg"),
    (".p5p", "p5p"),
    (".pkg", "pkg"),
    (".zip", "zip"),
)

# Signatures, checksums and similar companions are never packages.
EXCLUDED_SUFFIXES = (
    ".md5", ".sha256", ".sha512", ".sha1", ".asc", ".sig", ".pem",
    ".txt", ".crt", ".manifest", ".json",
)

ARCH_MAP = {
    "x64": "x86_64",
    "amd64": "x86_64",
    "x86_64": "x86_64",
    "x86-64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "armv8": "arm64",
    "x86": "x86",
    "i386": "x86",
    "i686": "x86",
    "universal2": "universal2",
    "s390x": "s390x",
    "ppc64le": "ppc64le",
    "powerpc": "powerpc",
    "ppc64": "ppc64",
    "sparc": "sparc",
}

OS_MAP = {
    "windows": "windows",
    "linux": "linux",
    "osx": "macos",
    "darwin": "macos",
    "mac": "macos",
    "macos": "macos",
    "solaris": "solaris",
    "sunos": "solaris",
    "aix": "aix",
    "freebsd": "freebsd",
}

BUILD_RE = re.compile(r"^[0-9a-f]{6,40}$")
OS_VARIANT_RE = re.compile(r"^([a-z]+)(\d+)$")  # e.g. freebsd14

URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>()\[\]{}\\,;`]+", re.I)


class _CandidateCollector(HTMLParser):
    """Collects every attribute value and text node.  No scripts are run."""

    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.chunks = []

    def handle_starttag(self, tag, attrs):
        for _name, value in attrs:
            if value:
                self.chunks.append(value)

    handle_startendtag = handle_starttag

    def handle_data(self, data):
        if data:
            self.chunks.append(data)

# Labels whose meaning depends on the OS: accepted as x86_64 only where the
# vendor's naming is certain ("darwin-intel", "darwin-64", "solaris-intel").
OS_SCOPED_ARCH = {"intel": ("macos", "solaris"), "64": ("macos",)}

_ESCAPE_RE = re.compile(r"\\u00(2[fF]|3[aA]|26)")
_ESCAPE_MAP = {"2f": "/", "3a": ":", "26": "&"}


def _decode_escapes(text):
    # JSON/JS style escapes commonly seen in data attributes and inline JSON.
    if "\\" in text:
        text = text.replace("\\/", "/")
        text = _ESCAPE_RE.sub(lambda m: _ESCAPE_MAP[m.group(1).lower()], text)
    if "&#" in text:
        text = text.replace("&#x2F;", "/").replace("&#47;", "/")
    return text


def extract_candidate_urls(html_text):
    """Return de-duplicated raw URL strings found in attributes and text."""
    parser = _CandidateCollector()
    parser.feed(html_text)
    parser.close()
    found = []
    seen = set()
    for chunk in parser.chunks:
        chunk = _decode_escapes(chunk)
        for match in URL_IN_TEXT_RE.findall(chunk):
            if match not in seen:
                seen.add(match)
                found.append(match)
    return found


def normalise_download_url(raw):
    """Strip query/fragment and enforce https://download.splunk.com exactly.

    Returns ``None`` for anything else.
    """
    try:
        parts = urlsplit(raw.strip())
    except ValueError:
        return None
    if parts.scheme.lower() != "https":
        return None
    if parts.username or parts.password:
        return None
    host = (parts.hostname or "").lower()
    if host != DOWNLOAD_HOST:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port not in (None, 443):
        return None
    path = parts.path
    if not path or "%" in path or "/../" in path or path.endswith("/.."):
        return None
    return urlunsplit(("https", DOWNLOAD_HOST, path, "", ""))


def _match_suffix(filename):
    lower = filename.lower()
    for suffix, ptype in PACKAGE_SUFFIXES:
        if lower.endswith(suffix):
            return filename[: len(filename) - len(suffix)], suffix, ptype
    return None, None, None


class ParseOutcome(object):
    """Result of parsing one URL: package, quarantine or ignore."""

    def __init__(self, kind, url, package=None, reason=None):
        self.kind = kind  # "package" | "quarantine" | "ignored"
        self.url = url
        self.package = package
        self.reason = reason


def parse_package_url(url):
    path = urlsplit(url).path
    m = PATH_RE.match(path)
    if not m:
        return ParseOutcome("ignored", url, reason="path_not_uf_release")
    version = m.group("version")
    raw_os = m.group("os")
    filename = m.group("filename")
    lower = filename.lower()
    for bad in EXCLUDED_SUFFIXES:
        if lower.endswith(bad):
            return ParseOutcome("ignored", url, reason="signature_or_checksum")

    stem, suffix, ptype = _match_suffix(filename)
    if stem is None:
        return ParseOutcome("quarantine", url, reason="unknown_package_suffix")

    prefix = "splunkforwarder-" + version
    if not stem.startswith(prefix) or len(stem) == len(prefix) or stem[len(prefix)] not in "-.":
        return ParseOutcome("quarantine", url, reason="filename_version_mismatch")
    try:
        versions.parse_version(version)
    except versions.VersionError:
        return ParseOutcome("quarantine", url, reason="invalid_version")

    rest = stem[len(prefix) + 1:]
    tokens = [t for t in re.split(r"[-.]", rest) if t != ""]
    if not tokens:
        return ParseOutcome("quarantine", url, reason="missing_build")
    build = tokens[0]
    if not BUILD_RE.match(build.lower()):
        return ParseOutcome("quarantine", url, reason="invalid_build_token")
    platform_tokens = tokens[1:]

    os_norm = OS_MAP.get(raw_os.lower())
    if os_norm is None:
        for tok in platform_tokens:
            if tok.lower() in OS_MAP:
                os_norm = OS_MAP[tok.lower()]
                break
    if os_norm is None:
        return ParseOutcome("quarantine", url, reason="unknown_os")

    # Architecture: collect normalised values from known tokens.  Labels that
    # mean different things per OS are only accepted where they are certain
    # (see OS_SCOPED_ARCH); a legacy Linux "intel" package is not assumed to
    # be 64-bit.
    raw_arch_tokens = []
    arch_values = set()
    for tok in platform_tokens:
        low = tok.lower()
        norm = ARCH_MAP.get(low)
        if norm is None and low in OS_SCOPED_ARCH:
            if os_norm not in OS_SCOPED_ARCH[low]:
                return ParseOutcome("quarantine", url, reason="ambiguous_arch_label")
            norm = "x86_64"
        if norm:
            raw_arch_tokens.append(tok)
            arch_values.add(norm)
    if len(arch_values) != 1:
        reason = "missing_arch" if not arch_values else "ambiguous_arch"
        return ParseOutcome("quarantine", url, reason=reason)

    arch = arch_values.pop()
    os_variant = None
    for tok in platform_tokens:
        m = OS_VARIANT_RE.match(tok.lower())
        if m and m.group(1) in OS_MAP:
            os_variant = tok.lower()
            break
    package = {
        "product": PRODUCT,
        "version": version,
        "version_parts": versions.parse_version(version),
        "version_sort_key": versions.sort_key(version),
        "branch": versions.branch_of(version),
        "build": build,
        "os": os_norm,
        "os_raw": raw_os,
        "os_variant": os_variant,
        "arch": arch,
        "arch_raw": "-".join(raw_arch_tokens),
        "platform_label_raw": "-".join(platform_tokens),
        "package_type": ptype,
        "package_suffix": suffix,
        "filename": filename,
        "package_url": url,
    }
    package["record_id"] = package_record_id(package)
    package["content_hash"] = package_content_hash(package)
    return ParseOutcome("package", url, package=package)


PACKAGE_IDENTITY_FIELDS = ("product", "version", "build", "os", "arch", "package_type", "filename")
PACKAGE_CONTENT_FIELDS = PACKAGE_IDENTITY_FIELDS + (
    "package_url", "os_raw", "arch_raw", "platform_label_raw", "package_suffix", "branch",
)


def package_record_id(pkg):
    """Source independent identity, so both pages share one ID."""
    return record_hash(pkg, PACKAGE_IDENTITY_FIELDS)


def package_content_hash(pkg):
    return record_hash(pkg, PACKAGE_CONTENT_FIELDS)


class PageParseResult(object):
    def __init__(self):
        self.packages = []  # unique by record_id, ordered
        self.quarantined = []  # list of {"url":..., "reason":...}
        self.ignored_count = 0
        self.candidate_count = 0
        self.duplicate_count = 0

    def counts(self):
        by_reason = {}
        for q in self.quarantined:
            by_reason[q["reason"]] = by_reason.get(q["reason"], 0) + 1
        return {
            "candidate_urls": self.candidate_count,
            "packages": len(self.packages),
            "quarantined": len(self.quarantined),
            "quarantine_reasons": by_reason,
            "ignored": self.ignored_count,
            "duplicates": self.duplicate_count,
        }


def parse_download_page(html_text):
    """Parse a download page into unique packages and quarantine records."""
    result = PageParseResult()
    by_id = {}
    quarantined_urls = set()
    for raw in extract_candidate_urls(html_text):
        url = normalise_download_url(raw)
        if url is None:
            continue
        result.candidate_count += 1
        outcome = parse_package_url(url)
        if outcome.kind == "ignored":
            result.ignored_count += 1
        elif outcome.kind == "quarantine":
            if url not in quarantined_urls:
                quarantined_urls.add(url)
                result.quarantined.append({"url": url, "reason": outcome.reason})
        else:
            pkg = outcome.package
            if pkg["record_id"] in by_id:
                # Same package seen as attribute and as wget text.
                result.duplicate_count += 1
                continue
            by_id[pkg["record_id"]] = pkg
            result.packages.append(pkg)
    return result


# --------------------------------------------------------------------------
# Latest computation (reference implementation; mirrored in SPL on the
# search tier).
# --------------------------------------------------------------------------

def _group_max(packages, key_fields):
    groups = {}
    for pkg in packages:
        key = tuple(pkg[f] for f in key_fields)
        groups.setdefault(key, []).append(pkg)
    out = {}
    for key, members in groups.items():
        best = max(versions.sort_tuple(p["version"]) for p in members)
        winners = [p for p in members if versions.sort_tuple(p["version"]) == best]
        out[key] = {
            "versions": sorted(set(p["version"] for p in winners)),
            "builds": sorted(set(p["build"] for p in winners)),
            "record_ids": sorted(p["record_id"] for p in winners),
            "sort_key": winners[0]["version_sort_key"],
            # All tied identities are retained.  Ambiguous only when the tied
            # winners disagree on version string or build (e.g. 10.6.2 vs
            # 10.6.2.0, or two builds); OS-variant packages of one build (e.g.
            # freebsd13 and freebsd14) are not ambiguous.
            "ambiguous": len(set(p["version"] for p in winners)) > 1 or len(set(p["build"] for p in winners)) > 1,
            "os_variants": sorted(set(p.get("os_variant") or "" for p in winners) - {""}),
        }
    return out


PLATFORM_KEY = ("product", "os", "arch", "package_type")
BRANCH_KEY = PLATFORM_KEY + ("branch",)


def compute_latest(current_packages, previous_packages):
    """Return (advertised, branch_latest, investigations).

    ``advertised`` uses the current page only, grouped per platform.
    ``branch_latest`` uses both validated snapshots grouped per platform and
    branch.  A historical version above the advertised version for the same
    platform is reported for investigation and never promoted.
    """
    advertised = _group_max(current_packages, PLATFORM_KEY)
    union = {}
    for pkg in list(current_packages) + list(previous_packages):
        union[pkg["record_id"]] = pkg
    branch_latest = _group_max(union.values(), BRANCH_KEY)
    historical_max = _group_max(previous_packages, PLATFORM_KEY)
    investigations = []
    for key, hist in historical_max.items():
        adv = advertised.get(key)
        if adv and hist["sort_key"] > adv["sort_key"]:
            investigations.append({
                "platform": dict(zip(PLATFORM_KEY, key)),
                "advertised_versions": adv["versions"],
                "historical_versions": hist["versions"],
                "reason": "historical_above_advertised",
            })
    return advertised, branch_latest, investigations
