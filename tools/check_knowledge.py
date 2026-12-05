#!/usr/bin/env python3
"""Static consistency checks for splunk_release_inventory_search.

Not a substitute for btool or a live search head: it checks that macros,
lookups and KV fields referenced by searches are defined consistently.
"""

import csv
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import confparse  # noqa: E402

APP = os.environ.get("UF_RELEASE_SEARCH_APP") or os.path.join(ROOT, "splunk_release_inventory_search")
MACRO_REF = re.compile(r"`([A-Za-z0-9_]+)(?:\(([^`]*)\))?`")
LOOKUP_REF = re.compile(r"\b(inputlookup|outputlookup|lookup)\s+(?:[a-z_]+=\S+\s+)*([A-Za-z0-9_]+)")
BUILTIN_SPL = {"uf_release"}


def load(name):
    with open(os.path.join(APP, "default", name)) as fh:
        return confparse.parse(fh.read(), name)


def split_args(text):
    depth, cur, out = 0, "", []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def main():
    problems = []
    macros, p1 = load("macros.conf")
    transforms, p2 = load("transforms.conf")
    collections, p3 = load("collections.conf")
    saved, p4 = load("savedsearches.conf")
    problems += p1 + p2 + p3 + p4
    defined = {}
    for stanza, kv in macros.items():
        if stanza == "default":
            continue
        m = re.match(r"^([A-Za-z0-9_]+)(?:\((\d+)\))?$", stanza)
        defined[(m.group(1), int(m.group(2) or 0))] = kv
        args = [a.strip() for a in kv.get("args", "").split(",") if a.strip()]
        if len(args) != int(m.group(2) or 0):
            problems.append("macro %s: args count mismatch" % stanza)
        for a in args:
            if "$%s$" % a not in kv.get("definition", ""):
                problems.append("macro %s: arg %s unused" % (stanza, a))
    texts = [("macro " + s, kv.get("definition", "")) for s, kv in macros.items()]
    # eval's '.' concatenation next to a digit lexes as a decimal (".30" or "30."), so a
    # macro expanding to a number must not be concatenated directly: wrap it in tostring().
    for where, text in texts + [("search " + s, kv.get("search", "")) for s, kv in saved.items()]:
        if re.search(r'"\s*\.\s*`|`\s*\.\s*"', text):
            problems.append("%s: concatenation directly against a macro; use tostring(`...`)" % where)
    texts += [("search " + s, kv.get("search", "")) for s, kv in saved.items()]
    for where, text in texts:
        for name, args in MACRO_REF.findall(text):
            n = len(split_args(args)) if args else 0
            if (name, n) not in defined:
                problems.append("%s: undefined macro `%s` with %d args" % (where, name, n))
        for _cmd, table in LOOKUP_REF.findall(text):
            if table not in transforms:
                problems.append("%s: undefined lookup %s" % (where, table))
    for stanza, kv in transforms.items():
        if stanza == "default":
            continue
        fields = [f.strip() for f in kv.get("fields_list", "").split(",") if f.strip()]
        mm = kv.get("max_matches")
        if mm is not None and not (mm.isdigit() and 1 <= int(mm) <= 1000):
            problems.append("transform %s: max_matches must be 1..1000 (Splunk ignores %s)" % (stanza, mm))
        if kv.get("external_type") == "kvstore":
            coll = kv.get("collection")
            if coll not in collections:
                problems.append("transform %s: collection %s undefined" % (stanza, coll))
            else:
                declared = set(k[len("field."):] for k in collections[coll] if k.startswith("field."))
                missing = set(fields) - declared - {"_key"}
                if missing:
                    problems.append("transform %s: fields not in collection: %s" % (stanza, sorted(missing)))
        elif "filename" in kv:
            path = os.path.join(APP, "lookups", kv["filename"])
            if not os.path.exists(path):
                problems.append("transform %s: missing %s" % (stanza, kv["filename"]))
    # Splunk prepends "search " to a saved search that does not begin with "|", so a search
    # that starts with a macro expanding to a generating command fails at dispatch.
    def head(text, depth=0):
        text = text.lstrip()
        m = re.match(r"`([A-Za-z0-9_]+)(?:\(([^`]*)\))?`", text)
        if m and depth < 10:
            kv = defined.get((m.group(1), len(split_args(m.group(2))) if m.group(2) else 0))
            if kv:
                return head(kv.get("definition", ""), depth + 1)
        return text
    for s_name, kv in saved.items():
        text = kv.get("search", "").lstrip()
        if text.startswith("`") and re.match(r"(\||(inputlookup|rest|makeresults|tstats|search)\b)", head(text)):
            problems.append("search %s starts with a macro that expands to a generating command; write | `macro`" % s_name)
    for stanza, kv in macros.items():
        if stanza.startswith("uf_installed_inventory") and kv.get("definition", "").lstrip().startswith("|"):
            problems.append("macro %s: inventory adapters must not start with a pipe" % stanza)
    # outputlookup field sets must be within fields_list
    for s, kv in saved.items():
        text = kv.get("search", "")
        m = re.search(r"\|\s*table\s+([^|]+)\|\s*outputlookup\s+(?:[a-z_]+=\S+\s+)*([A-Za-z0-9_]+)\s*$", text)
        if m:
            cols = set(m.group(1).split())
            table = m.group(2)
            allowed = set(f.strip() for f in transforms.get(table, {}).get("fields_list", "").split(","))
            extra = cols - allowed
            if extra:
                problems.append("search %s writes fields not in %s fields_list: %s" % (s, table, sorted(extra)))
    for name in ("uf_inventory_fixture.csv", "uf_release_expected_inputs.csv"):
        with open(os.path.join(APP, "lookups", name)) as fh:
            rows = list(csv.DictReader(fh))
        if not rows:
            problems.append("lookup %s empty" % name)
    for p in problems:
        print("PROBLEM: " + p)
    print("checked %d macros, %d saved searches, %d transforms: %s" % (
        len(defined), len(saved) - 1, len(transforms) - 1, "OK" if not problems else "%d problems" % len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
