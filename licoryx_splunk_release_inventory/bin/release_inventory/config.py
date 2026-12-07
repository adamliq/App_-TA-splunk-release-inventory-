"""Input parameter validation and HF-local proxy profile resolution.

Proxy profiles live in ``release_inventory.conf`` (``[proxy:<name>]``) in the
TA's ``local`` directory on the HF.  Proxy passwords live only in Splunk
credential storage (realm ``licoryx_splunk_release_inventory``).
"""

import configparser
import os
import re

from . import APP_NAME
from .http_client import ProxyProfile

CREDENTIAL_REALM = APP_NAME
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
COLLECTOR_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
TZ_OFFSET_RE = re.compile(r"^(?:UTC|Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)$")
OS_FAMILIES = ("linux", "windows", "macos", "solaris", "aix", "freebsd")


class ConfigError(ValueError):
    pass


def _int(params, name, default, lo, hi):
    raw = params.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        raise ConfigError("%s must be an integer" % name)
    if value < lo or value > hi:
        raise ConfigError("%s must be between %d and %d" % (name, lo, hi))
    return value


# name -> (default, min, max) for integer params shared by all schemes
COMMON_INT_PARAMS = {
    "timeout_seconds": (30, 5, 300),
    "max_retries": (3, 0, 10),
    "max_response_bytes": (8388608, 65536, 67108864),
    "max_run_seconds": (600, 60, 3600),
    "full_refresh_hours": (168, 1, 2160),
}

# Scheme-specific defaults for shared parameters.  The previous-releases page
# was ~14 MB at discovery (2026-12-05), so it gets headroom.
SCHEME_DEFAULT_OVERRIDES = {
    "splunk_previous_releases": {"max_response_bytes": 33554432},
}

SCHEME_INT_PARAMS = {
    "splunk_current_releases": {"min_expected_packages": (5, 1, 10000)},
    "splunk_previous_releases": {"min_expected_packages": (20, 1, 100000)},
    "splunk_product_lifecycle": {"min_expected_rows": (2, 1, 1000)},
    "splunk_security_advisories": {
        "max_bulletins_per_run": (25, 1, 500),
        "max_archive_pages_per_run": (5, 0, 200),
        "revisit_days": (30, 1, 365),
        "min_feed_items": (1, 0, 1000),
    },
}


def validate_params(scheme, params, profile_names=None):
    """Return a normalised parameter dict or raise ConfigError."""
    # splunkd adds framework keys (interval, index, host, python.version, ...)
    # so unknown keys are ignored here; unknown proxy profiles are rejected.
    out = {}
    overrides = SCHEME_DEFAULT_OVERRIDES.get(scheme, {})
    for name, (default, lo, hi) in COMMON_INT_PARAMS.items():
        out[name] = _int(params, name, overrides.get(name, default), lo, hi)
    for name, (default, lo, hi) in SCHEME_INT_PARAMS.get(scheme, {}).items():
        out[name] = _int(params, name, default, lo, hi)

    profile = (params.get("proxy_profile") or "").strip()
    if profile and profile != "direct":
        if not PROFILE_NAME_RE.match(profile):
            raise ConfigError("proxy_profile has invalid characters")
        if profile_names is not None and profile not in profile_names:
            raise ConfigError("unknown proxy_profile %s" % profile)
    out["proxy_profile"] = profile or "direct"

    collector_id = (params.get("collector_id") or "").strip()
    if collector_id and not COLLECTOR_ID_RE.match(collector_id):
        raise ConfigError("collector_id has invalid characters")
    out["collector_id"] = collector_id

    hosts = []
    for h in (params.get("additional_redirect_hosts") or "").split(","):
        h = h.strip().lower()
        if not h:
            continue
        if not HOSTNAME_RE.match(h) or not (h == "splunk.com" or h.endswith(".splunk.com")):
            raise ConfigError("additional_redirect_hosts must be approved *.splunk.com hostnames")
        hosts.append(h)
    out["additional_redirect_hosts"] = hosts

    if scheme in ("splunk_current_releases", "splunk_previous_releases"):
        fams = [f.strip().lower() for f in (params.get("required_os_families") or "linux,windows").split(",") if f.strip()]
        for f in fams:
            if f not in OS_FAMILIES:
                raise ConfigError("required_os_families: unknown family %s" % f)
        out["required_os_families"] = fams
    if scheme == "splunk_product_lifecycle":
        tz = (params.get("calendar_timezone") or "UTC").strip()
        if not TZ_OFFSET_RE.match(tz):
            raise ConfigError("calendar_timezone must be UTC or a fixed offset such as +10:00")
        out["calendar_timezone"] = tz
    return out


def tz_offset_minutes(tz):
    if tz in ("UTC", "Z"):
        return 0
    sign = -1 if tz[0] == "-" else 1
    digits = tz[1:].replace(":", "")
    return sign * (int(digits[:2]) * 60 + int(digits[2:]))


# --------------------------------------------------------------------------
# Proxy profiles
# --------------------------------------------------------------------------

def app_dir():
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def read_conf(name, base=None):
    """Merge default then local ``<name>.conf`` (local wins)."""
    base = base or app_dir()
    cp = configparser.RawConfigParser(strict=False, delimiters=("=",), comment_prefixes=("#", ";"))
    cp.optionxform = str
    for layer in ("default", "local"):
        path = os.path.join(base, layer, name + ".conf")
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    cp.read_file(fh, source=path)
            except (configparser.Error, UnicodeDecodeError) as exc:
                raise ConfigError("%s/%s.conf is malformed (%s)" % (layer, name, type(exc).__name__))
    return cp


def profile_names(base=None):
    cp = read_conf("release_inventory", base)
    names = set()
    for section in cp.sections():
        if section.startswith("proxy:"):
            names.add(section.split(":", 1)[1])
    return names


def resolve_profile(name, credential_lookup, base=None):
    """Build a ProxyProfile.  ``credential_lookup(realm, username)`` -> password."""
    cp = read_conf("release_inventory", base)
    general_ca = cp.get("general", "ca_bundle", fallback="").strip() if cp.has_section("general") else ""
    if name in (None, "", "direct"):
        if general_ca and not os.path.isfile(general_ca):
            raise ConfigError("[general] ca_bundle not found")
        return ProxyProfile("direct", ca_bundle=general_ca or None)
    section = "proxy:" + name
    if not cp.has_section(section):
        raise ConfigError("unknown proxy_profile %s" % name)
    proxy_url = cp.get(section, "proxy_url", fallback="").strip()
    username = cp.get(section, "username", fallback="").strip() or None
    ca_bundle = cp.get(section, "ca_bundle", fallback="").strip() or general_ca or None
    if not proxy_url:
        raise ConfigError("proxy profile %s has no proxy_url" % name)
    if not re.match(r"^http://[A-Za-z0-9.-]+(?::\d{1,5})?/?$", proxy_url):
        raise ConfigError("proxy profile %s: proxy_url must be http://host:port without credentials" % name)
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise ConfigError("proxy profile %s ca_bundle not found" % name)
    password = None
    if username:
        password = credential_lookup(CREDENTIAL_REALM, username)
        if password is None:
            raise ConfigError("credential for proxy profile %s not found in storage" % name)
    return ProxyProfile(name, proxy_url=proxy_url, username=username, password=password, ca_bundle=ca_bundle)


def splunk_credential_lookup(session_key):
    """Return a lookup function backed by Splunk storage/passwords."""

    def lookup(realm, username):
        import json
        from urllib.parse import quote
        try:
            import splunk.rest as rest  # provided by Splunk's Python
        except ImportError:
            raise ConfigError("Splunk REST library unavailable; cannot read credential storage")
        path = "/servicesNS/nobody/%s/storage/passwords/%s:%s:" % (
            quote(APP_NAME, safe=""), quote(realm, safe=""), quote(username, safe=""))
        try:
            resp, content = rest.simpleRequest(path, sessionKey=session_key, getargs={"output_mode": "json"})
        except Exception:
            return None
        if int(resp.status) != 200:
            return None
        entries = json.loads(content).get("entry", [])
        if not entries:
            return None
        return entries[0].get("content", {}).get("clear_password")

    return lookup
