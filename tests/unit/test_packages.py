from conftest import fixture_text

from release_inventory import packages


def _current():
    return packages.parse_download_page(fixture_text("packages", "current.html"))


def _previous():
    return packages.parse_download_page(fixture_text("packages", "previous.html"))


def test_wget_and_attribute_duplicates_parsed_once():
    r = _current()
    files = [p["filename"] for p in r.packages]
    assert len(files) == len(set(files))
    assert files.count("splunkforwarder-10.6.2.5-b07ce3b48d58-linux-amd64.tgz") == 1
    assert files.count("splunkforwarder-10.6.2.5-b07ce3b48d58-windows-x64.msi") == 1


def test_escaped_slashes_and_query_strings_normalised():
    r = _current()
    urls = [p["package_url"] for p in r.packages]
    assert all("?" not in u and "#" not in u for u in urls)
    assert any(u.endswith("windows-x86.msi") for u in urls)


def test_host_validation_is_exact():
    r = _current()
    for p in r.packages:
        assert p["package_url"].startswith("https://download.splunk.com/products/universalforwarder/releases/")
    assert packages.normalise_download_url("https://download.splunk.com.evil.example/x") is None
    assert packages.normalise_download_url("http://download.splunk.com/x") is None
    assert packages.normalise_download_url("https://u:p@download.splunk.com/x") is None
    assert packages.normalise_download_url("https://download.splunk.com:8443/x") is None
    assert packages.normalise_download_url("https://DOWNLOAD.splunk.com/a?b=c#d") == "https://download.splunk.com/a"


def test_signatures_excluded():
    r = _current()
    assert not any(p["filename"].endswith((".asc", ".sha512")) for p in r.packages)
    assert r.ignored_count >= 2


def test_architecture_mapping_and_raw_labels_preserved():
    by_file = dict((p["filename"], p) for p in _current().packages)
    assert by_file["splunkforwarder-10.6.2.5-b07ce3b48d58-linux-amd64.deb"]["arch"] == "x86_64"
    assert by_file["splunkforwarder-10.6.2.5-b07ce3b48d58-linux-amd64.deb"]["arch_raw"] == "amd64"
    assert by_file["splunkforwarder-10.6.2.5-b07ce3b48d58.aarch64.rpm"]["arch"] == "arm64"
    assert by_file["splunkforwarder-10.6.2.5-b07ce3b48d58-windows-x64.msi"]["arch"] == "x86_64"
    x86 = by_file["splunkforwarder-10.6.2.5-a1b2c3d4e5f6-windows-x86.msi"]
    assert x86["arch"] == "x86"  # kept distinct from x86_64
    assert by_file["splunkforwarder-10.6.2.5-b07ce3b48d58-darwin-universal2.tgz"]["os"] == "macos"


def test_windows_x86_and_x64_different_builds_preserved():
    wins = [p for p in _previous().packages if p["os"] == "windows" and p["version"] == "10.2.11"]
    assert sorted((p["arch"], p["build"]) for p in wins) == [("x86", "9999eeee0000"), ("x86_64", "7777dddd8888")]


def test_quarantine_counts():
    r = _current()
    assert r.counts()["quarantine_reasons"] == {"filename_version_mismatch": 1, "ambiguous_arch": 1}


def test_longest_suffix_first():
    o = packages.parse_package_url(
        "https://download.splunk.com/products/universalforwarder/releases/9.4.5/linux/"
        "splunkforwarder-9.4.5-0a0a0a0a0a0a-Linux-x86_64.tar.gz")
    assert o.kind == "package" and o.package["package_type"] == "tgz" and o.package["package_suffix"] == ".tar.gz"


def test_unknown_suffix_quarantined_not_dropped():
    o = packages.parse_package_url(
        "https://download.splunk.com/products/universalforwarder/releases/9.4.5/linux/"
        "splunkforwarder-9.4.5-0a0a0a0a0a0a-Linux-x86_64.bin")
    assert o.kind == "quarantine" and o.reason == "unknown_package_suffix"


def test_package_id_independent_of_source_page():
    cur = dict((p["filename"], p["record_id"]) for p in _current().packages)
    prev = dict((p["filename"], p["record_id"]) for p in _previous().packages)
    f = "splunkforwarder-10.6.2.5-b07ce3b48d58-linux-amd64.tgz"
    assert cur[f] == prev[f]


def test_equal_sort_keys_keep_distinct_identities_and_flag_ambiguity():
    prev = _previous().packages
    a = [p for p in prev if p["version"] in ("10.6.2", "10.6.2.0")]
    assert len(a) == 2 and len(set(p["record_id"] for p in a)) == 2
    only = [p for p in prev if p["version"] in ("10.6.2", "10.6.2.0")]
    _adv, branch, _inv = packages.compute_latest(only, [])
    entry = branch[("splunkforwarder", "linux", "x86_64", "tgz", "10.6")]
    assert entry["ambiguous"] is True and entry["versions"] == ["10.6.2", "10.6.2.0"]


def test_latest_computation():
    cur, prev = _current().packages, _previous().packages
    adv, branch, inv = packages.compute_latest(cur, prev)
    assert adv[("splunkforwarder", "linux", "x86_64", "tgz")]["versions"] == ["10.6.2.5"]
    assert branch[("splunkforwarder", "linux", "x86_64", "tgz", "10.2")]["versions"] == ["10.2.11"]
    assert branch[("splunkforwarder", "linux", "x86_64", "tgz", "10.6")]["versions"] == ["10.6.2.5"]
    assert inv == []


def test_historical_above_advertised_is_flagged_not_promoted():
    cur = _current().packages
    newer = packages.parse_package_url(
        "https://download.splunk.com/products/universalforwarder/releases/10.7.0/linux/"
        "splunkforwarder-10.7.0-abcabcabcabc-linux-amd64.tgz").package
    adv, _branch, inv = packages.compute_latest(cur, [newer])
    assert adv[("splunkforwarder", "linux", "x86_64", "tgz")]["versions"] == ["10.6.2.5"]
    assert inv and inv[0]["reason"] == "historical_above_advertised"


def test_os_variant_packages_of_one_build_are_not_ambiguous():
    base = "https://download.splunk.com/products/universalforwarder/releases/10.2.10/freebsd/"
    pk = [packages.parse_package_url(base + "splunkforwarder-10.2.10-aedbad1390ca-freebsd%s-amd64.tgz" % v).package
          for v in ("13", "14")]
    assert [p["os_variant"] for p in pk] == ["freebsd13", "freebsd14"]
    assert pk[0]["record_id"] != pk[1]["record_id"]
    _adv, branch, _inv = packages.compute_latest([], pk)
    e = branch[("splunkforwarder", "freebsd", "x86_64", "tgz", "10.2")]
    assert e["ambiguous"] is False and len(e["record_ids"]) == 2 and e["os_variants"] == ["freebsd13", "freebsd14"]


def test_two_builds_of_one_version_are_ambiguous():
    base = "https://download.splunk.com/products/universalforwarder/releases/10.2.10/linux/"
    pk = [packages.parse_package_url(base + "splunkforwarder-10.2.10-%s-linux-amd64.tgz" % b).package
          for b in ("aaaaaa111111", "bbbbbb222222")]
    _adv, branch, _inv = packages.compute_latest([], pk)
    assert branch[("splunkforwarder", "linux", "x86_64", "tgz", "10.2")]["ambiguous"] is True
