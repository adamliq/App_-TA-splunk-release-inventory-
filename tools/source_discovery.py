#!/usr/bin/env python3
"""Build stage 1: source discovery from the designated HF.

Fetches each source with the TA's own HTTP client (same TLS, proxy, redirect
and size rules as production), runs the parsers, and writes sanitised
captures plus an evidence record (UTC retrieval time, status, content type,
final URL, sizes, hashes, parse summary).  Nothing is indexed and no package
link is ever followed.

Run on the HF with Splunk's Python, for example:

  $SPLUNK_HOME/bin/splunk cmd python3 tools/source_discovery.py \\
      --proxy-url http://proxy.corp:8080 --ca-bundle /path/corp-root.pem --out captures/

Proxy credentials, if needed, are read from the environment variable named by
--proxy-password-env (never from the command line).
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "licoryx_splunk_release_inventory", "bin"))

from release_inventory import advisories, lifecycle, packages  # noqa: E402
from release_inventory.collectors import ADVISORY_ARCHIVE_URL, SOURCES  # noqa: E402
from release_inventory.http_client import (FEED_TYPES, HTML_TYPES, FetchError, HttpClient,  # noqa: E402
                                           ProxyProfile)

_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
_CSRF_RE = re.compile(r'(name="(?:csrf|_token|authenticity_token)[^"]*"\s+value=")[^"]*', re.I)


def sanitise(text):
    """Drop scripts that carry no package URLs and blank anti-forgery tokens."""
    def keep(m):
        return m.group(0) if "download.splunk.com" in m.group(1) else "<script></script>"
    text = _SCRIPT_RE.sub(keep, text)
    return _CSRF_RE.sub(r"\1REDACTED", text)


def summarise(name, body_text, raw):
    if name in ("current", "previous"):
        r = packages.parse_download_page(body_text)
        c = r.counts()
        c["os_families"] = sorted(set(p["os"] for p in r.packages))
        c["arch_by_os"] = {}
        for p in r.packages:
            c["arch_by_os"].setdefault(p["os"], set()).add("%s/%s" % (p["arch"], p["package_type"]))
        c["arch_by_os"] = dict((k, sorted(v)) for k, v in c["arch_by_os"].items())
        c["branches"] = sorted(set(p["branch"] for p in r.packages), key=lambda b: [int(x) for x in b.split(".")])
        c["quarantined_samples"] = r.quarantined[:10]
        return c
    if name == "lifecycle":
        recs, ev = lifecycle.parse_policy(body_text)
        return {"uf_rows": len(recs), "evidence": ev,
                "column_headings": sorted(set(tuple(r["evidence"]["column_headings"]) for r in recs)),
                "branches": [r["branch"] for r in recs]}
    if name == "feed":
        items = advisories.parse_feed(raw)
        return {"items": len(items), "newest": items[:3]}
    if name == "archive":
        urls, nxt = advisories.parse_archive_page(body_text, ADVISORY_ARCHIVE_URL)
        return {"bulletins": len(urls), "next_page": nxt,
                "first": urls[:1], "last": urls[-1:]}
    return {}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--proxy-url", default=None, help="http://host:port; omit for direct mode")
    ap.add_argument("--proxy-user", default=None)
    ap.add_argument("--proxy-password-env", default=None)
    ap.add_argument("--ca-bundle", default=None, help="Additional trust (e.g. inspection root)")
    ap.add_argument("--sample-bulletins", type=int, default=5)
    ap.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    args = ap.parse_args(argv)

    password = os.environ.get(args.proxy_password_env) if args.proxy_password_env else None
    profile = ProxyProfile("discovery", proxy_url=args.proxy_url, username=args.proxy_user,
                           password=password, ca_bundle=args.ca_bundle)
    client = HttpClient(profile=profile, timeout=30, max_retries=2, max_bytes=args.max_bytes)
    os.makedirs(args.out, exist_ok=True)
    targets = [
        ("current", SOURCES["splunk_current_releases"][1], HTML_TYPES),
        ("previous", SOURCES["splunk_previous_releases"][1], HTML_TYPES),
        ("lifecycle", SOURCES["splunk_product_lifecycle"][1], HTML_TYPES),
        ("feed", SOURCES["splunk_security_advisories"][1], FEED_TYPES),
        ("archive", ADVISORY_ARCHIVE_URL, HTML_TYPES),
    ]
    record = {"proxy_mode": profile.mode, "ca_bundle_added": bool(args.ca_bundle), "sources": []}
    feed_urls = []
    for name, url, accept in targets:
        entry = {"name": name, "url": url, "retrieved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            res = client.fetch(url, accept_types=accept)
            text = res.text()
            entry.update(status=res.status, content_type=res.headers.get("Content-Type"), final_url=res.final_url,
                         bytes=len(res.body), sha256=hashlib.sha256(res.body).hexdigest(),
                         attempts=res.attempts, elapsed_seconds=round(res.elapsed, 2))
            try:
                entry["parse"] = summarise(name, text, res.body)
            except Exception as exc:  # recorded, not fatal: this is discovery
                entry["parse_error"] = "%s: %s" % (type(exc).__name__, getattr(exc, "code", str(exc))[:200])
            ext = "xml" if name == "feed" else "html"
            with open(os.path.join(args.out, "%s.%s" % (name, ext)), "w", encoding="utf-8") as fh:
                fh.write(sanitise(text) if ext == "html" else text)
            if name == "feed":
                feed_urls = [i["url"] for i in advisories.parse_feed(res.body)]
        except FetchError as exc:
            entry.update(error=exc.code, status=exc.status)
        record["sources"].append(entry)
        print("%-9s %s" % (name, entry.get("error") or "%s %s bytes" % (entry["status"], entry["bytes"])))
    record["bulletins"] = []
    for url in feed_urls[: args.sample_bulletins]:
        entry = {"url": url, "retrieved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            res = client.fetch(url, accept_types=HTML_TYPES)
            header, rules, reviews = advisories.parse_bulletin(res.text(), url)
            entry.update(status=res.status, uf_applicable=header["uf_applicable"], rules=len(rules),
                         reviews=[r["review_reason"] for r in reviews], published=header["published_raw"],
                         revised=header["revised_raw"])
            with open(os.path.join(args.out, url.rsplit("/", 1)[-1] + ".html"), "w", encoding="utf-8") as fh:
                fh.write(sanitise(res.text()))
        except (FetchError, advisories.AdvisoryError) as exc:
            entry.update(error=exc.code)
        record["bulletins"].append(entry)
    with open(os.path.join(args.out, "discovery-record.json"), "w") as fh:
        json.dump(record, fh, indent=2, sort_keys=True, default=list)
        fh.write("\n")
    failed = [s["name"] for s in record["sources"] if "error" in s or "parse_error" in s]
    print("discovery record: %s; incomplete: %s" % (os.path.join(args.out, "discovery-record.json"), failed or "none"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
