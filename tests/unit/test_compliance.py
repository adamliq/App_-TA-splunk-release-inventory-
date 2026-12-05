"""Labelled-fixture compliance tests (reference implementation of the SPL)."""

import csv
import datetime
import os

import pytest
from conftest import FIXTURES, fixture_text

from release_inventory import advisories, compliance, lifecycle, packages

TODAY = datetime.date(2027, 8, 1)
STALE_BEFORE = "2027-07-01"


def _csv(name):
    with open(os.path.join(FIXTURES, "inventory", name), newline="") as fh:
        return list(csv.DictReader(fh))


def _latest_rows():
    cur = packages.parse_download_page(fixture_text("packages", "current.html")).packages
    prev = packages.parse_download_page(fixture_text("packages", "previous.html")).packages
    adv, branch, _inv = packages.compute_latest(cur, prev)
    rows = []
    for key, entry in branch.items():
        product, os_name, arch, ptype, br = key
        a = adv.get((product, os_name, arch, ptype))
        rows.append({"product": product, "os": os_name, "arch": arch, "package_type": ptype, "branch": br,
                     "advertised_version": a["versions"][-1] if a else None,
                     "branch_version": entry["versions"][-1]})
    return rows


def _rules():
    out = []
    for name in ("SVD-2099-0101", "SVD-2099-0102", "SVD-2099-0103", "SVD-2099-0104", "SVD-2098-1201"):
        _h, rules, reviews = advisories.parse_bulletin(
            fixture_text("advisories", name + ".html"), "https://advisory.splunk.com/advisories/" + name)
        for r in rules:
            r["rule_status"] = "active"
        out.extend(rules + reviews)
    return out


@pytest.fixture(scope="module")
def results():
    recs, _ = lifecycle.parse_policy(fixture_text("lifecycle", "support_policy.html"))
    lc = dict((r["branch"], r) for r in recs)
    latest, rules, approvals = _latest_rows(), _rules(), _csv("approvals.csv")
    out = {}
    for client in _csv("inventory.csv"):
        client = dict((k, v or None) for k, v in client.items())
        out[client["client_guid"]] = compliance.evaluate(
            client, latest, lc, rules, approvals, TODAY,
            client_stale=client["last_phone_home"][:10] < STALE_BEFORE)
    return out


@pytest.mark.parametrize("label", _csv("labels.csv"), ids=lambda l: l["case"])
def test_labelled_case(results, label):
    got = results[label["client_guid"]]
    for field in ("advertised_currency", "branch_currency", "support_phase", "advisory_status",
                  "approval_status", "evidence_freshness", "recommendation"):
        assert got[field] == label[field], (label["case"], field, got)
    assert got["advisory_match_count"] == int(label["advisory_match_count"])


def test_never_recommends_downgrade(results):
    for r in results.values():
        if r["advertised_currency"] == "ahead_unverified":
            assert r["recommendation"] == "review"


def test_unknown_arch_never_assumes_x64(results):
    r = results["00000000-0000-0000-0000-000000000005"]
    assert r["target_reason"] == "unknown_platform" and r["advertised_version"] is None


def test_unknown_package_type_requires_agreement():
    rows = [
        {"product": "p", "os": "linux", "arch": "x86_64", "package_type": "tgz", "branch": "1.0",
         "advertised_version": "1.0.2", "branch_version": "1.0.2"},
        {"product": "p", "os": "linux", "arch": "x86_64", "package_type": "rpm", "branch": "1.0",
         "advertised_version": "1.0.1", "branch_version": "1.0.1"},
    ]
    adv, br, reason = compliance.resolve_target(rows, "p", "linux", "x86_64", None, "1.0")
    assert adv is None and reason == "package_formats_disagree"
    adv, br, reason = compliance.resolve_target(rows, "p", "linux", "x86_64", "rpm", "1.0")
    assert (adv, br, reason) == ("1.0.1", "1.0.1", None)


def test_incomplete_advisory_catalogue_is_unknown_not_clean():
    client = {"installed_version": "10.2.11", "os": "linux", "arch": "x86_64", "package_type": "tgz"}
    r = compliance.evaluate(client, _latest_rows(), {}, [], [], TODAY, advisory_catalogue_complete=False)
    assert r["advisory_status"] == "unknown"


def test_dismissed_review_no_longer_blocks():
    recs, _ = lifecycle.parse_policy(fixture_text("lifecycle", "support_policy.html"))
    lc = dict((r["branch"], r) for r in recs)
    rules = _rules()
    client = {"installed_version": "10.6.2.5", "os": "linux", "arch": "x86_64", "package_type": "tgz"}
    before = compliance.evaluate(client, _latest_rows(), lc, rules, [], TODAY)
    assert before["advisory_status"] == "needs_review"
    dismissed = frozenset(r["record_id"] for r in rules if r.get("rule_status") == "needs_review")
    after = compliance.evaluate(client, _latest_rows(), lc, rules, [], TODAY, dismissed_review_ids=dismissed)
    assert after["advisory_status"] == "none_found"
