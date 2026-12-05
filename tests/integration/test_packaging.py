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


def test_ta_contains_no_search_objects_and_search_app_no_collector_code(tmp_path):
    build.main(["--out", str(tmp_path)])
    with tarfile.open(str(tmp_path / "TA-splunk-release-inventory-1.0.0.spl")) as tar:
        ta = tar.getnames()
    with tarfile.open(str(tmp_path / "splunk_release_inventory_search-1.0.0.spl")) as tar:
        sa = tar.getnames()
    assert not any(n.endswith(("savedsearches.conf", "collections.conf")) for n in ta)
    assert not any(n.endswith(".py") or "/bin/" in n for n in sa)


def test_verify_detects_local_and_enabled_input(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(ROOT, "TA-splunk-release-inventory"), str(src / "TA-splunk-release-inventory"))
    app = src / "TA-splunk-release-inventory"
    (app / "local").mkdir()
    (app / "local" / "inputs.conf").write_text("[x]\n")
    inputs = (app / "default" / "inputs.conf").read_text().replace("disabled = 1", "disabled = 0", 1)
    (app / "default" / "inputs.conf").write_text(inputs)
    old_root = build.ROOT
    try:
        build.ROOT = str(src)
        path = build.build("TA-splunk-release-inventory", str(tmp_path), "1.0.0")
    finally:
        build.ROOT = old_root
    problems, _ = build.verify(path, "TA-splunk-release-inventory", "1.0.0")
    assert any("must ship disabled" in p for p in problems)
    # local/ is excluded at build time, so it never reaches the package
    assert not any("local settings" in p for p in problems)


def test_knowledge_object_checks(tmp_path):
    script = os.path.join(ROOT, "tools", "check_knowledge.py")
    ok = subprocess.run([sys.executable, script], capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout
    copy = tmp_path / "app"
    shutil.copytree(os.path.join(ROOT, "splunk_release_inventory_search"), str(copy))
    ss = copy / "default" / "savedsearches.conf"
    ss.write_text(ss.read_text().replace("`uf_today`", "`uf_tomorrow`").replace(
        "lookup uf_release_lifecycle product branch", "lookup uf_release_missing product branch"))
    bad = subprocess.run([sys.executable, script], capture_output=True, text=True,
                         env=dict(os.environ, UF_RELEASE_SEARCH_APP=str(copy)))
    assert bad.returncode == 1
    assert "uf_tomorrow" in bad.stdout and "uf_release_missing" in bad.stdout
