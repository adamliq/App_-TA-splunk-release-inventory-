import pytest
from conftest import fixture_bytes, fixture_text

from release_inventory import advisories

BASE = "https://advisory.splunk.com/advisories/"


def bulletin(name):
    return advisories.parse_bulletin(fixture_text("advisories", name + ".html"), BASE + name.split("-rev")[0])


def test_feed_discovery_filters_hosts_and_strips_query():
    items = advisories.parse_feed(fixture_bytes("advisories", "feed.xml"))
    assert [i["advisory_id"] for i in items] == ["SVD-2099-0101", "SVD-2099-0102", "SVD-2099-0103"]
    assert all(i["url"].startswith(BASE) and "?" not in i["url"] for i in items)


def test_xxe_and_dtd_rejected():
    with pytest.raises(advisories.AdvisoryError) as exc:
        advisories.parse_feed(fixture_bytes("advisories", "feed_xxe.xml"))
    assert exc.value.code == "xml_dtd_rejected"


def test_malformed_feed():
    with pytest.raises(advisories.AdvisoryError) as exc:
        advisories.parse_feed(fixture_bytes("advisories", "feed_malformed.xml"))
    assert exc.value.code == "malformed_feed"


def test_archive_pagination():
    urls, nxt = advisories.parse_archive_page(fixture_text("advisories", "archive_page1.html"),
                                              "https://advisory.splunk.com/advisories")
    assert len(urls) == 4 and nxt == "https://advisory.splunk.com/advisories?page=2"
    urls2, nxt2 = advisories.parse_archive_page(fixture_text("advisories", "archive_page2.html"), nxt)
    assert urls2 == [BASE + "SVD-2098-1201"] and nxt2 is None


def test_uf_rules_with_platform_exclusion_and_fixed_per_branch():
    header, rules, reviews = bulletin("SVD-2099-0101")
    assert header["uf_applicable"] is True and not reviews
    assert header["cves"] == ["CVE-2099-10001"]
    assert header["cvss_version"] == "3.1" and header["cvss_score"] == 8.8 and header["severity"] == "high"
    by_branch = dict((r["branch"], r) for r in rules)
    assert set(by_branch) == {"10.6", "10.2"}  # Enterprise row ignored
    r106 = by_branch["10.6"]
    assert r106["platform"] == "windows" and r106["excluded_versions"] == ["10.6.1"]
    assert (r106["lower"], r106["upper"], r106["upper_inclusive"]) == ("10.6.0", "10.6.2", True)
    assert r106["fixed_version"] == "10.6.2.5"
    r102 = by_branch["10.2"]
    assert (r102["upper"], r102["upper_inclusive"], r102["fixed_version"]) == ("10.2.11", False, "10.2.11")
    assert r102["lower"] == "10.2.0" and r102["lower_bound_source"] == "base_version"
    assert all(r["affected_text"] for r in rules)  # original wording preserved


def test_enterprise_only_does_not_establish_uf_exposure():
    header, rules, reviews = bulletin("SVD-2099-0102")
    assert rules == [] and reviews == [] and header["uf_applicable"] is False


def test_unparsed_and_ambiguous_product_need_review():
    header, rules, reviews = bulletin("SVD-2099-0103")
    reasons = sorted(r["review_reason"] for r in reviews)
    assert reasons == ["ambiguous_product", "unparsed_range"]
    assert len(rules) == 1 and rules[0]["platform"] == "any" and rules[0]["platform_evidence"] == "none_stated"
    assert all(r["rule_status"] == "needs_review" for r in reviews)


def test_platform_in_prose_only_needs_review():
    _h, rules, reviews = bulletin("SVD-2099-0104")
    assert rules == [] and reviews[0]["review_reason"] == "platform_ambiguous"


def test_revision_produces_new_revision_id():
    h1, r1, _ = bulletin("SVD-2099-0101")
    h2, r2, _ = bulletin("SVD-2099-0101-rev2")
    assert h1["advisory_id"] == h2["advisory_id"]
    assert h1["revision_id"] != h2["revision_id"]
    assert h2["revised_raw"] == "2099-02-10"
    assert set(x["record_id"] for x in r1).isdisjoint(x["record_id"] for x in r2)


@pytest.mark.parametrize("text,inside,outside", [
    ("10.6.0 to 10.6.2", ["10.6.0", "10.6.2", "10.6.2.0"], ["10.5.9", "10.6.2.1"]),
    ("Below 10.2.11", ["10.2.9", "1.0.0"], ["10.2.11", "10.2.12"]),
    ("10.2.11 and earlier", ["10.2.11"], ["10.2.12"]),
    ("<= 9.4.5", ["9.4.5"], ["9.4.6"]),
    (">= 9.4.5", ["9.4.5", "10.0.0"], ["9.4.4"]),
    ("9.1.0 to 9.1.3, 9.2.0 to 9.2.1", ["9.1.2", "9.2.1"], ["9.1.9", "9.2.2"]),
    ("9.4.5", ["9.4.5"], ["9.4.4"]),
    ("Versions before 9.0", ["8.2.9"], ["9.0.0", "9.0.1"]),
])
def test_range_grammar(text, inside, outside):
    ranges, _ex, problem = advisories.parse_affected(text)
    assert problem is None
    for v in inside:
        assert any(r.contains(v) for r in ranges), v
    for v in outside:
        assert not any(r.contains(v) for r in ranges), v


@pytest.mark.parametrize("text", ["Various builds", "All versions", "10.6.2 to 10.6.0", "Below 10.x"])
def test_range_grammar_rejects(text):
    _r, _e, problem = advisories.parse_affected(text)
    assert problem


def test_not_affected_cell():
    assert advisories.parse_affected("-") == ([], [], None)


def test_rule_matching_platform_and_exclusions():
    _h, rules, _ = bulletin("SVD-2099-0101")
    r106 = [r for r in rules if r["branch"] == "10.6"][0]
    assert advisories.rule_matches(r106, "10.6.0", "windows") is True
    assert advisories.rule_matches(r106, "10.6.1", "windows") is False  # excluded
    assert advisories.rule_matches(r106, "10.6.0", "linux") is False
    assert advisories.rule_matches(r106, "10.6.0", None) is None  # unknown OS -> unknown
    assert advisories.rule_matches(r106, "10.6.2.5", "windows") is False  # fixed


def test_inline_markup_metadata_like_live_pages():
    h, _r, _v = bulletin("SVD-2099-0106")
    assert h["published_raw"] == "2099-02-05" and h["cvss_score"] == 6.5 and h["severity"] == "medium"


def test_unaffected_section_is_not_applicable_and_investigation_needs_review():
    h, rules, reviews = bulletin("SVD-2099-0105")
    assert rules == [] and [r["review_reason"] for r in reviews] == ["under_investigation"]
    assert h["uf_unaffected_statement"] is True and h["revised_raw"] == "2099-02-03"
    h6, rules6, reviews6 = bulletin("SVD-2099-0106")
    assert rules6 == [] and reviews6 == [] and h6["uf_applicable"] is False and h6["uf_unaffected_statement"]


def test_other_products_never_ambiguous():
    _h, _rules, reviews = bulletin("SVD-2099-0106")
    assert not any(r["review_reason"] == "ambiguous_product" for r in reviews)


def test_slash_form_uf_windows_and_versions_before_and_stream_forwarder():
    h, rules, reviews = bulletin("SVD-2099-0107")
    assert h["uf_applicable"] is True
    by = dict((r["branch"], r) for r in rules)
    assert set(by) == {"10.0"}  # Stream Forwarder row is another product
    assert by["10.0"]["platform"] == "windows" and by["10.0"]["upper"] == "10.0.2" and not by["10.0"]["upper_inclusive"]
    # The 8.2 row states no platform in a bulletin titled "for Windows": review, never "any".
    assert [(r["review_reason"], r["branch"]) for r in reviews] == [("platform_ambiguous", "8.2")]


def test_container_image_needs_review_not_host_rule():
    h, rules, reviews = bulletin("SVD-2099-0108")
    assert rules == [] and [r["review_reason"] for r in reviews] == ["container_image"]
    assert reviews[0]["branch"] == "10.0"


def test_status_table_unaffected_and_advance_notice_informational():
    h, rules, reviews = bulletin("SVD-2099-0109")
    assert rules == [] and reviews == [] and h["uf_unaffected_statement"] is True and h["uf_applicable"] is False
    h2, rules2, reviews2 = bulletin("SVD-2099-0110")
    assert h2["informational"] is True and reviews2 == [] and rules2 == []
