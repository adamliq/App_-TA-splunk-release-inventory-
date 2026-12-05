import io
import threading

from conftest import FakeClient, fixture_bytes, fixture_text, parse_stream, run

from release_inventory import collectors, state
from release_inventory.http_client import FetchError

CUR = collectors.SOURCES["splunk_current_releases"][1]
PREV = collectors.SOURCES["splunk_previous_releases"][1]
LIFE = collectors.SOURCES["splunk_product_lifecycle"][1]
FEED = collectors.SOURCES["splunk_security_advisories"][1]
ARCH = collectors.ADVISORY_ARCHIVE_URL
ADV = "https://advisory.splunk.com/advisories/"
PARAMS = {"index": "splunk_release_inventory", "interval": "21600"}


def _by_type(events):
    out = {}
    for st, ev, _el in events:
        out.setdefault(ev["record_type"], []).append((st, ev))
    return out


def test_current_snapshot_then_manifest_then_health(info, logger):
    client = FakeClient({CUR: fixture_text("packages", "current.html").encode()})
    health, events, raw = run("splunk_current_releases", "splunk_current_releases://uf_current",
                              PARAMS, info, logger, client, now=1_900_000_000)
    assert health["status"] == "success"
    types = [ev["record_type"] for _st, ev, _ in events]
    n = types.count("package")
    assert n == 9 and types[n:] == ["manifest", "run"]  # snapshot, manifest, health order
    byt = _by_type(events)
    manifest = byt["manifest"][0][1]
    assert manifest["expected_record_count"] == 9 and manifest["quarantine_count"] == 2
    assert len(set(ev["run_id"] for _s, ev, _ in events)) == 1
    pkg_st, pkg = byt["package"][0]
    assert pkg_st == "splunk:release:package"
    for f in ("schema_version", "collector_id", "source_id", "source_url", "run_id", "observed_at",
              "record_id", "content_hash"):
        assert pkg[f] not in (None, "")
    assert pkg["observed_at"] == "2030-03-17T17:46:40Z"
    assert events[0][2].findtext("time") == "1900000000"
    assert events[0][2].findtext("index") == "splunk_release_inventory"
    assert "SECRET-SESSION-KEY" not in raw and "<html" not in raw.lower()


def test_304_only_after_validated_snapshot(info, logger):
    page = fixture_text("packages", "current.html").encode()
    client = FakeClient({CUR: [page, 304]})
    run("splunk_current_releases", "s://a", PARAMS, info, logger, client, now=1_900_000_000)
    health, events, _ = run("splunk_current_releases", "s://a", PARAMS, info, logger, client, now=1_900_003_600)
    assert health["status"] == "unchanged" and health["validated_run_id"]
    assert [ev["record_type"] for _s, ev, _ in events] == ["run"]
    assert client.calls[1]["etag"] == '"e1"'


def test_304_without_prior_snapshot_forces_unconditional(info, logger):
    page = fixture_text("packages", "current.html").encode()
    client = FakeClient({CUR: [304, page]})
    health, _e, _ = run("splunk_current_releases", "s://b", PARAMS, info, logger, client)
    assert health["status"] == "success"
    assert client.calls[1]["etag"] is None


def test_periodic_full_refresh_drops_validators(info, logger):
    page = fixture_text("packages", "current.html").encode()
    client = FakeClient({CUR: page})
    p = dict(PARAMS, full_refresh_hours="1")
    run("splunk_current_releases", "s://c", p, info, logger, client, now=1_900_000_000)
    run("splunk_current_releases", "s://c", p, info, logger, client, now=1_900_000_000 + 7200)
    assert client.calls[1]["etag"] is None


def test_failure_keeps_last_good_and_emits_failed_health(info, logger):
    page = fixture_text("packages", "current.html").encode()
    client = FakeClient({CUR: [page, FetchError("server_error", status=503)]})
    run("splunk_current_releases", "s://d", PARAMS, info, logger, client, now=1_900_000_000)
    health, events, _ = run("splunk_current_releases", "s://d", PARAMS, info, logger, client, now=1_900_021_600)
    assert health["status"] == "failed" and health["error_code"] == "server_error"
    assert [ev["record_type"] for _s, ev, _ in events] == ["run"]
    st = state.CheckpointStore(info["checkpoint_dir"], "s://d").load()
    assert st["last_validated_run_id"] and st["consecutive_failures"] == 1
    assert events[0][1]["last_validated_run_id"] == st["last_validated_run_id"]


def test_login_or_incomplete_page_rejected(info, logger):
    client = FakeClient({CUR: b"<html><body><p>Please sign in to continue</p></body></html>"})
    health, events, _ = run("splunk_current_releases", "s://e", PARAMS, info, logger, client)
    assert health["status"] == "failed" and health["error_code"] == "incomplete_snapshot"
    assert [ev["record_type"] for _s, ev, _ in events] == ["run"]


def test_required_os_family_missing(info, logger):
    client = FakeClient({CUR: fixture_text("packages", "current.html").encode()})
    p = dict(PARAMS, required_os_families="linux,windows,aix")
    health, _e, _ = run("splunk_current_releases", "s://f", p, info, logger, client)
    assert health["error_code"] == "required_os_missing"


def test_disappearance_only_after_two_complete_snapshots(info, logger):
    prev = fixture_text("packages", "previous.html")
    trimmed = prev.replace("9.4.5", "0.0.0")  # 9.4.5 row becomes invalid -> package gone
    trimmed = trimmed.replace("splunkforwarder-0.0.0", "splunkforwarder-9.9.9")  # mismatch -> quarantined
    client = FakeClient({PREV: [prev.encode(), trimmed.encode(), FetchError("timeout"), trimmed.encode()]})
    p = dict(PARAMS, min_expected_packages="5")
    _h, e1, _ = run("splunk_previous_releases", "p://a", p, info, logger, client, now=1_900_000_000)
    _h, e2, _ = run("splunk_previous_releases", "p://a", p, info, logger, client, now=1_900_086_400)
    assert "package_disappearance" not in _by_type(e2)
    h3, _e3, _ = run("splunk_previous_releases", "p://a", p, info, logger, client, now=1_900_172_800)
    assert h3["status"] == "failed"  # failed runs do not count
    _h, e4, _ = run("splunk_previous_releases", "p://a", p, info, logger, client, now=1_900_259_200)
    gone = _by_type(e4)["package_disappearance"]
    assert len(gone) == 1 and gone[0][1]["version"] == "9.4.5"
    assert _by_type(e4)["manifest"][0][1]["disappearance_count"] == 1


def test_lost_state_triggers_unconditional_fetch(info, logger, tmp_path):
    page = fixture_text("packages", "current.html").encode()
    client = FakeClient({CUR: page})
    run("splunk_current_releases", "s://g", PARAMS, info, logger, client)
    store = state.CheckpointStore(info["checkpoint_dir"], "s://g")
    with open(store.path, "w") as fh:
        fh.write("{corrupt")
    health, _e, _ = run("splunk_current_releases", "s://g", PARAMS, info, logger, client)
    assert client.calls[1]["etag"] is None and health["lost_state"] is True and health["status"] == "success"


def test_parallel_stanza_is_locked(info, logger):
    client = FakeClient({CUR: fixture_text("packages", "current.html").encode()})
    with state.StanzaLock(info["checkpoint_dir"], "s://h"):
        health, events, _ = run("splunk_current_releases", "s://h", PARAMS, info, logger, client)
    assert health["status"] == "skipped" and health["error_code"] == "stanza_locked"
    assert client.calls == []
    # A different stanza is not blocked.
    with state.StanzaLock(info["checkpoint_dir"], "s://other"):
        health, _e, _ = run("splunk_current_releases", "s://h", PARAMS, info, logger, client)
    assert health["status"] == "success"


def test_lifecycle_run(info, logger):
    client = FakeClient({LIFE: fixture_text("lifecycle", "support_policy.html").encode()})
    health, events, _ = run("splunk_product_lifecycle", "l://a", PARAMS, info, logger, client)
    byt = _by_type(events)
    assert health["status"] == "success" and len(byt["lifecycle"]) == 4
    assert byt["manifest"][0][1]["expected_record_count"] == 4
    assert byt["lifecycle"][0][0] == "splunk:release:lifecycle"


def test_lifecycle_without_uf_scope_fails(info, logger):
    client = FakeClient({LIFE: fixture_text("lifecycle", "enterprise_only.html").encode()})
    health, events, _ = run("splunk_product_lifecycle", "l://b", PARAMS, info, logger, client)
    assert health["error_code"] == "uf_scope_not_found"
    assert [ev["record_type"] for _s, ev, _ in events] == ["run"]


def _adv_routes(rev2=False):
    routes = {
        FEED: fixture_bytes("advisories", "feed.xml"),
        ARCH: fixture_text("advisories", "archive_page1.html").encode(),
        ARCH + "?page=2": fixture_text("advisories", "archive_page2.html").encode(),
    }
    for name in ("SVD-2099-0101", "SVD-2099-0102", "SVD-2099-0103", "SVD-2099-0104", "SVD-2098-1201"):
        routes[ADV + name] = fixture_text("advisories", name + ".html").encode()
    if rev2:
        routes[ADV + "SVD-2099-0101"] = fixture_text("advisories", "SVD-2099-0101-rev2.html").encode()
    return routes


def test_advisory_bootstrap_is_bounded_and_resumes(info, logger):
    p = dict(PARAMS, max_bulletins_per_run="3", max_archive_pages_per_run="1")
    client = FakeClient(_adv_routes())
    h1, e1, _ = run("splunk_security_advisories", "a://x", p, info, logger, client, now=1_900_000_000)
    s1 = _by_type(e1)["sync_summary"][0][1]
    assert h1["status"] == "success" and s1["bulletins_fetched"] == 3
    assert s1["backfill_complete"] is False and s1["catalogue_complete"] is False
    h2, e2, _ = run("splunk_security_advisories", "a://x", p, info, logger, client, now=1_900_021_600)
    s2 = _by_type(e2)["sync_summary"][0][1]
    assert s2["backfill_complete"] is True and s2["known_bulletins"] == 5
    assert s2["coverage_start_advisory_id"] == "SVD-2098-1201"


def test_advisory_revision_and_zero_change_summary(info, logger):
    p = dict(PARAMS, max_bulletins_per_run="10", max_archive_pages_per_run="5")
    client = FakeClient(_adv_routes())
    run("splunk_security_advisories", "a://y", p, info, logger, client, now=1_900_000_000)
    # Nothing changed: summary says zero changed, catalogue_complete stays true.
    _h, e2, _ = run("splunk_security_advisories", "a://y", p, info, logger, client, now=1_900_021_600)
    s2 = _by_type(e2)["sync_summary"][0][1]
    assert s2["bulletins_changed"] == 0 and s2["catalogue_complete"] is True and s2["known_bulletins"] == 5
    # Revision: feed pubDate changes -> bulletin refetched and full revision republished.
    routes = _adv_routes(rev2=True)
    routes[FEED] = fixture_bytes("advisories", "feed.xml").replace(
        b"SVD-2099-0101 UF Windows privilege escalation</title><link>https://advisory.splunk.com/advisories/"
        b"SVD-2099-0101</link><pubDate>Tue, 06 Jan 2099",
        b"SVD-2099-0101 UF Windows privilege escalation</title><link>https://advisory.splunk.com/advisories/"
        b"SVD-2099-0101</link><pubDate>Tue, 10 Feb 2099")
    client3 = FakeClient(routes)
    _h, e3, _ = run("splunk_security_advisories", "a://y", p, info, logger, client3, now=1_900_043_200)
    byt = _by_type(e3)
    assert len(byt["bulletin"]) == 1
    b = byt["bulletin"][0][1]
    assert b["advisory_id"] == "SVD-2099-0101" and b["supersedes_revision_id"] and b["rule_count"] == 2
    assert all(ev["revision_id"] == b["revision_id"] for _s, ev in byt["advisory_rule"])


def test_advisory_bulletin_failure_is_partial_and_retried(info, logger):
    p = dict(PARAMS, max_bulletins_per_run="10")
    routes = _adv_routes()
    routes[ADV + "SVD-2099-0103"] = [FetchError("timeout"), fixture_text("advisories", "SVD-2099-0103.html").encode()]
    client = FakeClient(routes)
    h1, _e, _ = run("splunk_security_advisories", "a://z", p, info, logger, client, now=1_900_000_000)
    assert h1["status"] == "partial" and h1["bulletins_failed"] == 1
    h2, e2, _ = run("splunk_security_advisories", "a://z", p, info, logger, client, now=1_900_021_600)
    assert h2["status"] == "success"
    assert any(ev["advisory_id"] == "SVD-2099-0103" for _s, ev in _by_type(e2)["bulletin"])


def test_malformed_feed_fails_run(info, logger):
    routes = _adv_routes()
    routes[FEED] = fixture_bytes("advisories", "feed_xxe.xml")
    health, events, _ = run("splunk_security_advisories", "a://m", PARAMS, info, logger, FakeClient(routes))
    assert health["status"] == "failed" and health["error_code"] == "xml_dtd_rejected"


def test_interrupted_write_leaves_previous_checkpoint(info, logger, monkeypatch):
    page = fixture_text("packages", "current.html").encode()
    client = FakeClient({CUR: page})
    run("splunk_current_releases", "s://w", PARAMS, info, logger, client)
    store = state.CheckpointStore(info["checkpoint_dir"], "s://w")
    before = open(store.path).read()

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(state.os, "replace", boom)
    health, _e, _ = run("splunk_current_releases", "s://w", PARAMS, info, logger, client)
    assert health["status"] == "failed"
    assert open(store.path).read() == before
    import os
    assert not [f for f in os.listdir(info["checkpoint_dir"]) if f.startswith(".tmp-")]
