#!/usr/bin/env python3
"""Save every table on the vendor support-policy page as CSV, exactly as published.

  python3 tools/support_policy_csv.py --out data/support-policy \
      [--proxy-url http://proxy:8080] [--ca-bundle /path/root.pem] [--from-file page.html]

One request with the app's own HTTP client (strict TLS, approved hosts only, no
retries).  Writes one CSV per table, a ``_notes.txt`` beside any table with
footnotes, and ``index.csv``.  Files are rewritten only on a successful fetch and
parse, so a refusal (exit status 2) leaves the previous files in place.  Output
is deterministic: an unchanged page produces byte-identical files.
"""
import argparse
import csv
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "licoryx_splunk_release_inventory", "bin"))
from release_inventory import htmlblocks  # noqa: E402
from release_inventory.http_client import HTML_TYPES, FetchError, HttpClient, ProxyProfile  # noqa: E402

URL = "https://www.splunk.com/en_us/legal/splunk-software-support-policy.html"
MIN_TABLES = 2


def extract(html_text):
    """Return [(heading, header, rows, notes)] for every table on the page."""
    blocks, _links = htmlblocks.parse(html_text)
    out = []
    for table, heading, notes in htmlblocks.tables_with_context(blocks):
        header = table.header or (table.rows[0] if table.rows else [])
        rows = table.rows if table.header else table.rows[1:]
        keep = []
        for note in notes:  # footnotes, up to and including the page's "Last Updated" line
            keep.append(note)
            if note.lower().startswith("last updated"):
                break
        else:
            keep = [n for n in notes if n.startswith("*") or n.lower().startswith(("note", "exception"))]
        out.append((heading or "", header, rows, keep))
    return out


def file_names(tables):
    """Stable names: a heading that appears twice gets _part1, _part2 (not a version range, which would change)."""
    slugs = [re.sub(r"[^a-z0-9]+", "_", t[0].split("/")[0].lower()).strip("_")[:40] or "table" for t in tables]
    names, seen = [], {}
    for i, slug in enumerate(slugs, 1):
        seen[slug] = seen.get(slug, 0) + 1
        names.append("%02d_%s%s" % (i, slug, "_part%d" % seen[slug] if slugs.count(slug) > 1 else ""))
    return names


def write(tables, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    names = file_names(tables)
    wanted = {"index.csv"}
    index = []
    for name, (heading, header, rows, notes) in zip(names, tables):
        width = max([len(header)] + [len(r) for r in rows])
        with open(os.path.join(out_dir, name + ".csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            for r in [header] + rows:
                w.writerow(list(r) + [""] * (width - len(r)))
        wanted.add(name + ".csv")
        if notes:
            with open(os.path.join(out_dir, name + "_notes.txt"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(notes) + "\n")
            wanted.add(name + "_notes.txt")
        index.append([len(index) + 1, heading, name + ".csv", len(rows), len(header), len(notes)])
    with open(os.path.join(out_dir, "index.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["table", "heading", "file", "rows", "columns", "notes"])
        w.writerows(index)
    for stale in sorted(os.listdir(out_dir)):  # a table that left the page leaves no stale file behind
        if stale not in wanted and re.match(r"^\d\d_.*(\.csv|_notes\.txt)$", stale):
            os.remove(os.path.join(out_dir, stale))
    return index


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--proxy-url", default=None, help="http://host:port; omit for direct mode")
    ap.add_argument("--ca-bundle", default=None, help="additional trust, e.g. an inspection root")
    ap.add_argument("--from-file", default=None, help="parse a saved copy of the page instead of fetching")
    args = ap.parse_args(argv)
    if args.from_file:
        with open(args.from_file, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        client = HttpClient(profile=ProxyProfile("csv", proxy_url=args.proxy_url, ca_bundle=args.ca_bundle),
                            timeout=30, max_retries=0, max_bytes=8 * 1024 * 1024)
        try:
            text = client.fetch(URL, accept_types=HTML_TYPES).text()
        except FetchError as exc:
            print("fetch failed: %s (HTTP %s); existing files left unchanged" % (exc.code, exc.status))
            return 2
    tables = extract(text)
    if len(tables) < MIN_TABLES or not any(t[2] for t in tables):
        print("only %d tables found; existing files left unchanged" % len(tables))
        return 3
    for row in write(tables, args.out):
        print("%2d  %-55s %3d rows" % (row[0], row[1][:55], row[3]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
