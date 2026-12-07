import io
import os
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TA_BIN = os.path.join(ROOT, "licoryx_splunk_release_inventory", "bin")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
if TA_BIN not in sys.path:
    sys.path.insert(0, TA_BIN)

from release_inventory.http_client import FetchError, FetchResult  # noqa: E402


def fixture_text(*parts):
    with open(os.path.join(FIXTURES, *parts), "r", encoding="utf-8") as fh:
        return fh.read()


def fixture_bytes(*parts):
    with open(os.path.join(FIXTURES, *parts), "rb") as fh:
        return fh.read()


class FakeClient(object):
    """Maps URL -> list of responses (bytes, FetchError, int status, or callable)."""

    def __init__(self, routes):
        self.routes = dict((k, list(v) if isinstance(v, list) else [v]) for k, v in routes.items())
        self.calls = []

    def fetch(self, url, accept_types=None, etag=None, last_modified=None):
        self.calls.append({"url": url, "etag": etag, "last_modified": last_modified})
        queue = self.routes.get(url)
        if not queue:
            raise FetchError("network_error")
        item = queue[0] if len(queue) == 1 else queue.pop(0)
        if callable(item):
            item = item(url, etag, last_modified)
        if isinstance(item, FetchError):
            raise item
        if item == 304:
            return FetchResult(304, b"", {}, url, 0.01, 1)
        ctype = "application/rss+xml" if url.endswith(".xml") else "text/html; charset=utf-8"
        return FetchResult(200, item, {"Content-Type": ctype, "ETag": '"e1"'}, url, 0.01, 1)


def parse_stream(text):
    """Parse modular input <stream> output into a list of (sourcetype, dict)."""
    import json
    if not text:
        return []
    root = ET.fromstring(text)
    out = []
    for ev in root.findall("event"):
        out.append((ev.findtext("sourcetype"), json.loads(ev.findtext("data")), ev))
    return out


@pytest.fixture
def info(tmp_path):
    return {"server_host": "hf01", "session_key": "SECRET-SESSION-KEY", "checkpoint_dir": str(tmp_path / "ckpt")}


@pytest.fixture
def logger():
    import logging
    lg = logging.getLogger("test_release_inventory")
    lg.addHandler(logging.NullHandler())
    return lg


def run(scheme, stanza, params, info, logger, client, now=None):
    from release_inventory import collectors
    out = io.StringIO()
    health = collectors.run_stanza(scheme, stanza, params, info, out, logger,
                                   client_factory=lambda p: client, now=now)
    return health, parse_stream(out.getvalue()), out.getvalue()
