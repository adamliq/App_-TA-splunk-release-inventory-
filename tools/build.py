#!/usr/bin/env python3
"""Build reproducible .spl packages, verify them, and write a release manifest.

Usage: python3 tools/build.py [--out dist]
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import confparse  # noqa: E402

APPS = ("TA-splunk-release-inventory", "splunk_release_inventory_search")
EXCLUDE_DIRS = {"local", "__pycache__", ".git", ".pytest_cache", "tests", ".idea", ".vscode"}
EXCLUDE_FILES = {"local.meta", ".DS_Store", "Thumbs.db", ".gitignore", ".gitkeep"}
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".swp", ".log", ".bak", "~", ".orig", ".rej")
FIXED_MTIME = int(os.environ.get("SOURCE_DATE_EPOCH", "1767225600"))  # 2026-01-01T00:00:00Z


def read_version():
    with open(os.path.join(ROOT, "VERSION")) as fh:
        return fh.read().strip()


def collect(app):
    base = os.path.join(ROOT, app)
    files = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            if name in EXCLUDE_FILES or name.endswith(EXCLUDE_SUFFIXES) or name.startswith("."):
                continue
            full = os.path.join(dirpath, name)
            files.append(os.path.relpath(full, base).replace(os.sep, "/"))
    return files


def _mode(rel):
    return 0o755 if rel.startswith("bin/") and rel.endswith(".py") and rel.count("/") == 1 else 0o644


def build(app, out_dir, version):
    rel_files = collect(app)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs = sorted(set([app] + ["%s/%s" % (app, os.path.dirname(f)) for f in rel_files if "/" in f]
                          + ["%s/%s" % (app, "/".join(f.split("/")[:k])) for f in rel_files
                             for k in range(1, f.count("/"))]))
        for d in dirs:
            ti = tarfile.TarInfo(d)
            ti.type, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = (
                tarfile.DIRTYPE, 0o755, FIXED_MTIME, 0, 0, "", "")
            tar.addfile(ti)
        for rel in rel_files:
            with open(os.path.join(ROOT, app, rel), "rb") as fh:
                data = fh.read()
            ti = tarfile.TarInfo("%s/%s" % (app, rel))
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = (
                len(data), _mode(rel), FIXED_MTIME, 0, 0, "", "")
            tar.addfile(ti, io.BytesIO(data))
    path = os.path.join(out_dir, "%s-%s.spl" % (app, version))
    with open(path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            gz.write(buf.getvalue())
    return path


def verify(path, app, version):
    """Verify the PACKAGED configuration, not just the source tree."""
    problems = []
    files = {}
    with tarfile.open(path, "r:gz") as tar:
        members = tar.getmembers()
        tops = set(m.name.split("/")[0] for m in members)
        if tops != {app}:
            problems.append("expected exactly one top directory %s, got %s" % (app, sorted(tops)))
        for m in members:
            if m.name.startswith("/") or ".." in m.name.split("/"):
                problems.append("unsafe path %s" % m.name)
            if m.issym() or m.islnk():
                problems.append("link not allowed %s" % m.name)
            parts = m.name.split("/")
            if "local" in parts[1:2] or m.name.endswith("local.meta"):
                problems.append("local settings packaged: %s" % m.name)
            if m.name.endswith((".pyc", ".pyo")) or "__pycache__" in parts or "tests" in parts[1:2]:
                problems.append("excluded content packaged: %s" % m.name)
            if m.isfile():
                files[m.name[len(app) + 1:]] = tar.extractfile(m).read()
    app_conf, p = confparse.parse(files.get("default/app.conf", b"").decode(), "app.conf")
    problems += p
    if app_conf.get("launcher", {}).get("version") != version or app_conf.get("id", {}).get("version") != version:
        problems.append("app.conf version does not match release %s" % version)
    if app_conf.get("id", {}).get("name") != app or app_conf.get("package", {}).get("id") != app:
        problems.append("app.conf id does not match directory")
    cfu = app_conf.get("package", {}).get("check_for_updates", "true").lower()
    if cfu in ("false", "0", "f"):
        problems.append("check_for_updates must not be disabled")
    for name, data in files.items():
        if name.endswith(".conf"):
            _s, p = confparse.parse(data.decode("utf-8"), name)
            problems += p
        lower = data.lower()
        for secret in (b"password =", b"clear_password", b"sessionkey="):
            if secret in lower and not name.startswith("README/") and not name.endswith(".py"):
                problems.append("possible secret in %s" % name)
    if "default/inputs.conf" in files:
        inputs, _p = confparse.parse(files["default/inputs.conf"].decode(), "inputs.conf")
        for stanza, kv in inputs.items():
            if "://" in stanza and kv.get("disabled") not in ("1", "true"):
                problems.append("input %s must ship disabled" % stanza)
    if "default/savedsearches.conf" in files:
        ss, _p = confparse.parse(files["default/savedsearches.conf"].decode(), "savedsearches.conf")
        for stanza, kv in ss.items():
            if kv.get("enableSched") == "1" and kv.get("disabled") != "1":
                problems.append("scheduled search %s must ship disabled" % stanza)
            if any(k.startswith("action.") and v == "1" for k, v in kv.items()):
                problems.append("alert action enabled in %s" % stanza)
    return problems, sorted(files)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"))
    args = ap.parse_args(argv)
    version = read_version()
    os.makedirs(args.out, exist_ok=True)
    manifest = {"release": version, "source_date_epoch": FIXED_MTIME, "packages": []}
    failed = False
    for app in APPS:
        path = build(app, args.out, version)
        problems, files = verify(path, app, version)
        digest = sha256(path)
        manifest["packages"].append({
            "app": app, "file": os.path.basename(path), "sha256": digest,
            "bytes": os.path.getsize(path), "file_count": len(files), "verification_problems": problems})
        print("%s  %s  %s" % (digest, os.path.basename(path), "OK" if not problems else "FAILED"))
        for p in problems:
            print("  - " + p)
        failed = failed or bool(problems)
    with open(os.path.join(args.out, "SHA256SUMS"), "w") as fh:
        for pkg in manifest["packages"]:
            fh.write("%s  %s\n" % (pkg["sha256"], pkg["file"]))
    with open(os.path.join(args.out, "release-manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
