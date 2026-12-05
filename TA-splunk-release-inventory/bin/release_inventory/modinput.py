"""Splunk modular input protocol (scheme, validation, streaming, clean exit).

Implemented with the standard library so the TA has no vendored SDK.  The
protocol XML from splunkd is parsed with DTDs rejected.
"""

import socket
import sys
from xml.sax.saxutils import escape

from . import config
from .advisories import AdvisoryError, safe_fromstring
from .log import get_logger

COMMON_ARGS = (
    ("timeout_seconds", "Request timeout (seconds)", "Per request timeout, 5-300.", "number"),
    ("max_retries", "Maximum retries", "Retries for 429, 5xx and network errors, 0-10.", "number"),
    ("proxy_profile", "Proxy profile", "Name of a [proxy:<name>] stanza in release_inventory.conf, or 'direct'.",
     "string"),
    ("max_response_bytes", "Maximum response bytes", "Responses larger than this are rejected.", "number"),
    ("max_run_seconds", "Maximum run seconds", "Upper bound on one collection run.", "number"),
    ("full_refresh_hours", "Full refresh hours", "Force an unconditional fetch after this many hours.", "number"),
    ("collector_id", "Collector ID", "Stable identifier for this collector. Defaults to the server host.",
     "string"),
    ("additional_redirect_hosts", "Additional redirect hosts",
     "Comma separated, approved *.splunk.com hosts allowed as redirect targets.", "string"),
)

SCHEME_ARGS = {
    "splunk_current_releases": (
        ("min_expected_packages", "Minimum expected packages", "Smaller snapshots are rejected as incomplete.",
         "number"),
        ("required_os_families", "Required OS families", "Comma separated families that must be present.",
         "string"),
    ),
    "splunk_previous_releases": (
        ("min_expected_packages", "Minimum expected packages", "Smaller snapshots are rejected as incomplete.",
         "number"),
        ("required_os_families", "Required OS families", "Comma separated families that must be present.",
         "string"),
    ),
    "splunk_product_lifecycle": (
        ("min_expected_rows", "Minimum expected rows", "Fewer UF branches is treated as incomplete.", "number"),
        ("calendar_timezone", "Calendar timezone", "UTC or fixed offset (e.g. +10:00) for date-only deadlines.",
         "string"),
    ),
    "splunk_security_advisories": (
        ("max_bulletins_per_run", "Bulletins per run", "Upper bound on bulletin fetches per run.", "number"),
        ("max_archive_pages_per_run", "Archive pages per run", "Upper bound on archive pages per run.", "number"),
        ("revisit_days", "Revisit days", "Re-fetch known bulletins after this many days to catch revisions.",
         "number"),
        ("min_feed_items", "Minimum feed items", "Feeds with fewer items are rejected.", "number"),
    ),
}

TITLES = {
    "splunk_current_releases": ("UF current releases", "Advertised Universal Forwarder packages (current downloads)."),
    "splunk_previous_releases": ("UF previous releases", "All Universal Forwarder branches and older patches."),
    "splunk_product_lifecycle": ("UF product lifecycle", "Universal Forwarder support policy dates."),
    "splunk_security_advisories": ("Splunk security advisories", "Advisory bulletins and UF applicability rules."),
}


def scheme_xml(scheme):
    title, description = TITLES[scheme]
    args = []
    for name, label, desc, dtype in COMMON_ARGS + SCHEME_ARGS[scheme]:
        args.append(
            '<arg name="%s"><title>%s</title><description>%s</description><data_type>%s</data_type>'
            "<required_on_create>false</required_on_create><required_on_edit>false</required_on_edit></arg>"
            % (escape(name), escape(label), escape(desc), dtype))
    return (
        "<scheme><title>%s</title><description>%s</description>"
        "<use_external_validation>true</use_external_validation>"
        "<use_single_instance>false</use_single_instance>"
        "<streaming_mode>xml</streaming_mode>"
        "<endpoint><args>%s</args></endpoint></scheme>" % (escape(title), escape(description), "".join(args)))


def _params(element):
    out = {}
    for param in element.findall("param"):
        out[param.get("name")] = (param.text or "").strip()
    return out


def parse_validation(data):
    root = safe_fromstring(data)
    item = root.find("item")
    if item is None:
        raise ValueError("no item")
    return item.get("name"), _params(item)


def parse_input(data):
    root = safe_fromstring(data)
    info = {
        "server_host": root.findtext("server_host") or socket.gethostname(),
        "server_uri": root.findtext("server_uri"),
        "session_key": root.findtext("session_key"),
        "checkpoint_dir": root.findtext("checkpoint_dir"),
        "stanzas": [],
    }
    conf = root.find("configuration")
    if conf is not None:
        for stanza in conf.findall("stanza"):
            info["stanzas"].append((stanza.get("name"), _params(stanza)))
    return info


def main(scheme, run_stanza, argv=None, stdin=None, stdout=None):
    """Entry point shared by the four input scripts.  Returns an exit code."""
    argv = sys.argv[1:] if argv is None else argv
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    # Events carry vendor text (e.g. "≤ 9.1.2").  Never depend on the locale
    # encoding of the pipe to splunkd (cp1252 on a Windows forwarder).
    if hasattr(stdout, "reconfigure"):
        try:
            stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (ValueError, OSError):  # pragma: no cover - detached or odd stream
            pass
    logger = get_logger(scheme)
    if argv and argv[0] == "--scheme":
        stdout.write(scheme_xml(scheme))
        stdout.flush()
        return 0
    if argv and argv[0] == "--validate-arguments":
        try:
            _name, params = parse_validation(stdin.read())
            config.validate_params(scheme, params, profile_names=config.profile_names() | {"direct"})
        except (config.ConfigError, ValueError, AdvisoryError) as exc:
            stdout.write("<error><message>%s</message></error>" % escape(str(exc)))
            stdout.flush()
            return 1
        return 0
    try:
        info = parse_input(stdin.read())
    except (ValueError, AdvisoryError):
        logger.error("event=input_config_unreadable")
        return 1
    exit_code = 0
    for stanza, params in info["stanzas"]:
        try:
            run_stanza(stanza, params, info, stdout, logger)
        except Exception as exc:  # last resort; health event already attempted
            logger.exception("event=stanza_crashed stanza=%s error=%s", stanza, type(exc).__name__)
            exit_code = 1
    stdout.flush()
    return exit_code
