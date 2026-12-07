#!/usr/bin/env python3
"""Generate docs/sample-events/*.json by running the real collectors over the
SYNTHETIC fixtures (no network).  One JSON event per line, grouped by
sourcetype, exactly as the modular inputs would emit them."""

import io
import json
import logging
import os
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "licoryx_splunk_release_inventory", "bin"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from conftest import FakeClient, fixture_bytes, fixture_text  # noqa: E402
from release_inventory import collectors  # noqa: E402

NOW = 1924992000  # 2031-01-01T00:00:00Z, obviously synthetic


def main():
    out_dir = os.path.join(ROOT, "docs", "sample-events")
    os.makedirs(out_dir, exist_ok=True)
    adv = "https://advisory.splunk.com/advisories/"
    routes = {
        collectors.SOURCES["splunk_current_releases"][1]: fixture_text("packages", "current.html").encode(),
        collectors.SOURCES["splunk_previous_releases"][1]: fixture_text("packages", "previous.html").encode(),
        collectors.SOURCES["splunk_product_lifecycle"][1]: fixture_text("lifecycle", "support_policy.html").encode(),
        collectors.SOURCES["splunk_security_advisories"][1]: fixture_bytes("advisories", "feed.xml"),
        collectors.ADVISORY_ARCHIVE_URL: fixture_text("advisories", "archive_page1.html").encode(),
        collectors.ADVISORY_ARCHIVE_URL + "?page=2": fixture_text("advisories", "archive_page2.html").encode(),
    }
    for name in ("SVD-2099-0101", "SVD-2099-0102", "SVD-2099-0103", "SVD-2099-0104", "SVD-2098-1201"):
        routes[adv + name] = fixture_text("advisories", name + ".html").encode()
    client = FakeClient(routes)
    logger = logging.getLogger("sample")
    logger.addHandler(logging.NullHandler())
    by_st = {}
    with tempfile.TemporaryDirectory() as ckpt:
        info = {"server_host": "synthetic-hf", "checkpoint_dir": ckpt}
        for scheme, stanza, extra in (
                ("splunk_current_releases", "splunk_current_releases://uf_current", {}),
                ("splunk_previous_releases", "splunk_previous_releases://uf_previous", {"min_expected_packages": "5"}),
                ("splunk_product_lifecycle", "splunk_product_lifecycle://uf_lifecycle", {}),
                ("splunk_security_advisories", "splunk_security_advisories://uf_advisories", {})):
            buf = io.StringIO()
            params = dict({"index": "splunk_release_inventory"}, **extra)
            collectors.run_stanza(scheme, stanza, params, info, buf, logger, client_factory=lambda p: client, now=NOW)
            for ev in ET.fromstring(buf.getvalue()).findall("event"):
                by_st.setdefault(ev.findtext("sourcetype"), []).append(json.loads(ev.findtext("data")))
    for st, events in sorted(by_st.items()):
        path = os.path.join(out_dir, st.replace(":", "_") + ".json")
        with open(path, "w") as fh:
            for e in events:
                fh.write(json.dumps(e, sort_keys=True) + "\n")
        print("%-28s %3d events -> %s" % (st, len(events), os.path.relpath(path, ROOT)))


if __name__ == "__main__":
    main()
