"""Regressions for defects found by code review and by running on Splunk."""
import io
import os

import pytest
from conftest import FakeClient, fixture_bytes, fixture_text, parse_stream, run

from release_inventory import advisories, collectors, config, events, htmlblocks, lifecycle, modinput, packages
from release_inventory.http_client import FetchError, looks_like_login_page

FEED = collectors.SOURCES["splunk_security_advisories"][1]
ARCH = collectors.ADVISORY_ARCHIVE_URL
ADV = "https://advisory.splunk.com/advisories/"
PARAMS = {"index": "splunk_release_inventory", "interval": "21600"}

BULLETIN = """<html><head><title>%(title)s</title></head><body>
<h1>%(h1)s</h1><p>Advisory ID: SVD-2099-0901</p><p>Published: 2099-09-01</p>%(extra)s
<h2>Affected Products</h2><table>
<tr><th>Product</th><th>Base Version</th><th>Affected Version</th><th>Fix Version</th></tr>
<tr><td>Splunk Universal Forwarder</td><td>9.0</td><td>%(affected)s</td><td>%(fixed)s</td></tr>
</table></body></html>"""


def bulletin(**kw):
    d = {"title": "SVD-2099-0901", "h1": "Issue in Splunk Universal Forwarder", "extra": "",
         "affected": "9.0.0 to 9.0.5", "fixed": "9.0.6"}
    d.update(kw)
    return advisories.parse_bulletin(BULLETIN % d, ADV + "SVD-2099-0901")


# ---- login detection ------------------------------------------------------

@pytest.mark.parametrize("html", [
    b"<html><head><title>Authenticated Blind SSRF in Splunk Enterprise | Splunk</title></head></html>",
    b"<html><head><title>Splunk Blog Index</title></head></html>",
    b"<html><head><title>Login bypass in Splunk Web</title></head><body>advisory text</body></html>",
    b"<html><head><title>Universal Forwarder</title></head><body><input type='password'></body></html>",
])
def test_vendor_pages_are_not_login_pages(html):
    assert not looks_like_login_page(html)


@pytest.mark.parametrize("html", [
    b"<html><head><title>Sign In - Corp SSO</title></head><body><input type=\"password\" name=p></body></html>",
    b"<html><head><title> Log in to continue</title></head><body><input name=p type=password></body></html>",
    b"<html><body><form method=post action=\"https://corp.okta.example/app/sso\"></form></body></html>",
])
def test_interstitials_are_login_pages(html):
    assert looks_like_login_page(html)


def test_feed_item_titles_never_trigger_login_detection(tmp_path):
    from release_inventory.http_client import FetchResult, HttpClient
    client = HttpClient(approved_hosts=("advisory.splunk.com",))
    body = b"<rss><channel><item><title>Sign in bypass allows unauthenticated access</title></item></channel></rss>"
    client._validate(FetchResult(200, body, {"Content-Type": "application/xml"}, FEED, 0.1, 1),
                     ("application/xml",))


# ---- lifecycle dates ------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("Sept 30, 2026", "2026-09-30"), ("Sept. 30, 2026", "2026-09-30"), ("30 Sept 2026", "2026-09-30"),
    ("June 31, 2026", None), ("Extended to June 30, 2026", "2026-06-30"),
])
def test_parse_date_never_recurses(text, expected):
    assert lifecycle.parse_date(text)[0] == expected


# ---- XML hardening --------------------------------------------------------

def test_dtd_rejected_in_utf16():
    doc = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">'
           '<!ENTITY b "&a;&a;&a;&a;">]><rss><channel><title>&b;</title></channel></rss>').encode("utf-16")
    with pytest.raises(advisories.AdvisoryError) as exc:
        advisories.safe_fromstring(doc)
    assert exc.value.code == "xml_dtd_rejected"


def test_plain_feed_still_parses():
    assert advisories.parse_feed(fixture_bytes("advisories", "feed.xml"))


# ---- bulletin robustness --------------------------------------------------

@pytest.mark.parametrize("kw", [{"affected": "9.0.0 to 9.0.123456"}, {"fixed": "build 20240514.1"}])
def test_out_of_range_version_becomes_review_not_crash(kw):
    _header, rules, reviews = bulletin(**kw)
    assert rules == [] and [r["review_reason"] for r in reviews] == ["invalid_version_in_range"]


@pytest.mark.parametrize("html", ["<table><td>x</td></table>", "<table><tr><td>a</tr></td></table>"])
def test_malformed_tables_do_not_crash(html):
    htmlblocks.parse(html)


def test_severity_only_from_cvss_line():
    header, _r, _v = bulletin(h1="RCE by a low-privileged user in Splunk Universal Forwarder")
    assert header["severity"] is None
    header, _r, _v = bulletin(extra="<p>CVSSv3.1 Score: 8.8, High</p>")
    assert header["severity"] == "high" and header["cvss_score"] == 8.8
    header, _r, _v = bulletin(extra="<p>Highest CVSSv3.1 Score: 8.1, High</p><p>CVSSv3.1 Score: 4.3, Medium</p>")
    assert header["severity"] == "high" and header["cvss_score"] == 8.1


# ---- advisories: nothing is lost when the feed answers 304 ---------------

def _routes():
    routes = {FEED: [fixture_bytes("advisories", "feed.xml"), 304, 304],
              ARCH: fixture_text("advisories", "archive_page1.html").encode(),
              ARCH + "?page=2": fixture_text("advisories", "archive_page2.html").encode()}
    for name in ("SVD-2099-0101", "SVD-2099-0102", "SVD-2099-0103", "SVD-2099-0104", "SVD-2098-1201"):
        routes[ADV + name] = fixture_text("advisories", name + ".html").encode()
    return routes


def _summary(evts):
    return [ev for _s, ev, _e in evts if ev["record_type"] == "sync_summary"][0]


def test_failed_bulletin_is_retried_after_feed_304(info, logger):
    routes = _routes()
    routes[ADV + "SVD-2099-0103"] = [FetchError("timeout"), fixture_text("advisories", "SVD-2099-0103.html").encode()]
    client = FakeClient(routes)
    p = dict(PARAMS, max_bulletins_per_run="10")
    h1, e1, _ = run("splunk_security_advisories", "a://r", p, info, logger, client, now=1_900_000_000)
    s1 = _summary(e1)
    assert h1["status"] == "partial" and s1["catalogue_complete"] is False and s1["bulletins_pending"] >= 1
    h2, e2, _ = run("splunk_security_advisories", "a://r", p, info, logger, client, now=1_900_021_600)
    assert h2["http_status"] == 304 and h2["status"] == "success"
    assert any(ev.get("advisory_id") == "SVD-2099-0103" and ev["record_type"] == "bulletin" for _s, ev, _e in e2)


def test_cap_does_not_strand_feed_items_and_completeness_waits(info, logger):
    client = FakeClient(_routes())
    p = dict(PARAMS, max_bulletins_per_run="1")
    seen = set()
    complete = []
    for i in range(8):
        _h, evts, _ = run("splunk_security_advisories", "a://c", p, info, logger, client, now=1_900_000_000 + i * 21600)
        seen.update(ev["advisory_id"] for _s, ev, _e in evts if ev["record_type"] == "bulletin")
        s = _summary(evts)
        complete.append(s["catalogue_complete"])
        assert not (s["catalogue_complete"] and s["bulletins_pending"])
    assert {"SVD-2099-0101", "SVD-2099-0102", "SVD-2099-0103", "SVD-2099-0104", "SVD-2098-1201"} <= seen
    assert complete[0] is False and complete[-1] is True


def test_unparseable_bulletin_does_not_abort_run(info, logger, monkeypatch):
    real = advisories.parse_bulletin

    def flaky(text, url):
        if url.endswith("SVD-2099-0102"):
            raise RuntimeError("unexpected markup")
        return real(text, url)
    monkeypatch.setattr(advisories, "parse_bulletin", flaky)
    h, evts, _ = run("splunk_security_advisories", "a://u", dict(PARAMS, max_bulletins_per_run="10"),
                     info, logger, FakeClient(_routes()), now=1_900_000_000)
    assert h["status"] == "partial" and h["bulletins_failed"] == 1 and h.get("error_code") is None
    assert _summary(evts)["catalogue_complete"] is False


# ---- packages -------------------------------------------------------------

def test_intel_label_is_x86_64_only_on_macos():
    base = "https://download.splunk.com/products/universalforwarder/releases/"
    mac = packages.parse_package_url(base + "10.0.0/osx/splunkforwarder-10.0.0-e8eb0c4654f8-darwin-intel.dmg")
    assert mac.kind == "package" and mac.package["arch"] == "x86_64" and mac.package["arch_raw"] == "intel"
    sol = packages.parse_package_url(base + "9.3.14/solaris/splunkforwarder-9.3.14-af0e6c130d34-solaris-intel.p5p")
    assert sol.kind == "package" and sol.package["arch"] == "x86_64" and sol.package["os"] == "solaris"
    lin = packages.parse_package_url(base + "6.2.0/linux/splunkforwarder-6.2.0-237341-linux-2.6-intel.deb")
    assert lin.kind == "quarantine" and lin.reason == "ambiguous_arch_label"


# ---- configuration and stream encoding -----------------------------------

def test_malformed_conf_is_a_config_error(tmp_path):
    os.makedirs(str(tmp_path / "local"))
    (tmp_path / "local" / "release_inventory.conf").write_text("[general]\nthis line has no delimiter\n")
    with pytest.raises(config.ConfigError):
        config.profile_names(str(tmp_path))


def test_missing_direct_ca_bundle_is_a_config_error(tmp_path):
    os.makedirs(str(tmp_path / "local"))
    (tmp_path / "local" / "release_inventory.conf").write_text("[general]\nca_bundle = /nonexistent/root.pem\n")
    with pytest.raises(config.ConfigError):
        config.resolve_profile("direct", lambda r, u: None, str(tmp_path))


def test_missing_checkpoint_dir_still_emits_health(logger):
    out = io.StringIO()
    health = collectors.run_stanza("splunk_current_releases", "s://n", PARAMS, {"server_host": "hf"}, out, logger,
                                   client_factory=lambda p: FakeClient({}))
    assert health["status"] == "failed" and health["error_code"] == "config_invalid"
    assert [ev["record_type"] for _s, ev, _e in parse_stream(out.getvalue())] == ["run"]


def test_stream_survives_a_cp1252_stdout():
    raw = io.BytesIO()
    stdout = io.TextIOWrapper(raw, encoding="cp1252")

    def run_stanza(stanza, params, info, out, logger):
        w = events.EventWriter(stanza, None, out)
        w.write("st", {"affected_text": "\u2264 9.1.2"}, 1)
        w.close()
    xml = ("<input><server_host>h</server_host><checkpoint_dir>/tmp</checkpoint_dir><configuration>"
           "<stanza name='s://x'><param name='interval'>60</param></stanza></configuration></input>")
    assert modinput.main("splunk_current_releases", run_stanza, argv=[], stdin=io.StringIO(xml), stdout=stdout) == 0
    stdout.flush()
    assert "\u2264 9.1.2" in raw.getvalue().decode("utf-8")
