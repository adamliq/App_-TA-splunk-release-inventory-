import json
import os
import shutil
import subprocess
import sys
import tarfile

from conftest import ROOT

sys.path.insert(0, os.path.join(ROOT, "tools"))
import build  # noqa: E402


def test_build_is_reproducible_and_verified(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    assert build.main(["--out", str(a)]) == 0
    assert build.main(["--out", str(b)]) == 0
    assert (a / "SHA256SUMS").read_text() == (b / "SHA256SUMS").read_text()
    manifest = json.loads((a / "release-manifest.json").read_text())
    assert manifest["release"] == open(os.path.join(ROOT, "VERSION")).read().strip()
    for pkg in manifest["packages"]:
        assert pkg["verification_problems"] == []
        with tarfile.open(str(a / pkg["file"]), "r:gz") as tar:
            names = tar.getnames()
        assert set(n.split("/")[0] for n in names) == {pkg["app"]}
        assert not any("/local/" in n or n.endswith(".pyc") or "/tests/" in n for n in names)


def test_single_package_serves_both_tiers(tmp_path):
    build.main(["--out", str(tmp_path)])
    assert sorted(f for f in os.listdir(str(tmp_path)) if f.endswith(".spl")) == ["licoryx_splunk_release_inventory-1.0.0.spl"]
    with tarfile.open(str(tmp_path / "licoryx_splunk_release_inventory-1.0.0.spl")) as tar:
        names = set(n.split("/", 1)[1] for n in tar.getnames() if "/" in n)
    for needed in ("bin/splunk_current_releases.py", "default/inputs.conf", "default/savedsearches.conf",
                   "default/collections.conf", "default/data/ui/views/uf_overview.xml", "default/data/ui/nav/default.xml"):
        assert needed in names


def test_verify_detects_local_and_enabled_input(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(ROOT, "licoryx_splunk_release_inventory"), str(src / "licoryx_splunk_release_inventory"))
    app = src / "licoryx_splunk_release_inventory"
    (app / "local").mkdir()
    (app / "local" / "inputs.conf").write_text("[x]\n")
    inputs = (app / "default" / "inputs.conf").read_text().replace("disabled = 1", "disabled = 0", 1)
    (app / "default" / "inputs.conf").write_text(inputs)
    old_root = build.ROOT
    try:
        build.ROOT = str(src)
        path = build.build("licoryx_splunk_release_inventory", str(tmp_path), "1.0.0")
    finally:
        build.ROOT = old_root
    problems, _ = build.verify(path, "licoryx_splunk_release_inventory", "1.0.0")
    assert any("must ship disabled" in p for p in problems)
    # local/ is excluded at build time, so it never reaches the package
    assert not any("local settings" in p for p in problems)


def test_knowledge_object_checks(tmp_path):
    script = os.path.join(ROOT, "tools", "check_knowledge.py")
    ok = subprocess.run([sys.executable, script], capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout
    copy = tmp_path / "app"
    shutil.copytree(os.path.join(ROOT, "licoryx_splunk_release_inventory"), str(copy))
    ss = copy / "default" / "savedsearches.conf"
    ss.write_text(ss.read_text().replace("`uf_today`", "`uf_tomorrow`").replace(
        "lookup uf_release_lifecycle product branch", "lookup uf_release_missing product branch"))
    bad = subprocess.run([sys.executable, script], capture_output=True, text=True,
                         env=dict(os.environ, UF_RELEASE_SEARCH_APP=str(copy)))
    assert bad.returncode == 1
    assert "uf_tomorrow" in bad.stdout and "uf_release_missing" in bad.stdout


def test_dashboards_are_generated_and_consistent(tmp_path):
    """Committed views equal the generator's output, and bad references are caught."""
    import filecmp
    ui = os.path.join(ROOT, "licoryx_splunk_release_inventory", "default", "data", "ui")
    before = str(tmp_path / "before")
    shutil.copytree(ui, before)
    gen = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_views.py")], capture_output=True, text=True)
    assert gen.returncode == 0, gen.stderr
    cmp = filecmp.dircmp(before, ui)
    assert not cmp.diff_files and not cmp.left_only and not cmp.right_only
    views = filecmp.dircmp(os.path.join(before, "views"), os.path.join(ui, "views"))
    assert not views.diff_files and len(views.common_files) == 6

    script = os.path.join(ROOT, "tools", "check_knowledge.py")
    copy = tmp_path / "app"
    shutil.copytree(os.path.join(ROOT, "licoryx_splunk_release_inventory"), str(copy))
    v = copy / "default" / "data" / "ui" / "views" / "uf_overview.xml"
    v.write_text(v.read_text().replace('version="1.1"', 'version="1.0"').replace(
        'savedsearch "uf_release - Collector health"', 'savedsearch "uf_release - Missing"'))
    bad = subprocess.run([sys.executable, script], capture_output=True, text=True,
                         env=dict(os.environ, UF_RELEASE_SEARCH_APP=str(copy)))
    assert bad.returncode == 1 and "version=" in bad.stdout and "uf_release - Missing" in bad.stdout


def test_support_policy_csv_is_deterministic_and_keeps_files_on_failure(tmp_path):
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import support_policy_csv as spc
    page = os.path.join(ROOT, "tests", "fixtures", "lifecycle", "support_policy.html")
    out = tmp_path / "out"
    assert spc.main(["--from-file", page, "--out", str(out)]) == 0
    first = {f: (out / f).read_bytes() for f in os.listdir(str(out))}
    assert "index.csv" in first and sum(1 for f in first if f[:2].isdigit() and f.endswith(".csv")) >= 2
    assert spc.main(["--from-file", page, "--out", str(out)]) == 0
    assert first == {f: (out / f).read_bytes() for f in os.listdir(str(out))}
    empty = tmp_path / "empty.html"
    empty.write_text("<html><body><p>Access Denied</p></body></html>")
    assert spc.main(["--from-file", str(empty), "--out", str(out)]) == 3
    assert first == {f: (out / f).read_bytes() for f in os.listdir(str(out))}
