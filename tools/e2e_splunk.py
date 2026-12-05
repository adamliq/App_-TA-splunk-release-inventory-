#!/usr/bin/env python3
"""End-to-end check of both apps on a disposable TEST Splunk instance.

Never run this against production: it enables the inputs, runs the writer
searches, creates test roles/users and exercises rollback.

Prerequisites on the instance: both packages installed, the index created and
(if needed) local/release_inventory.conf with the proxy profile and ca_bundle.

    SPLUNK_PASSWORD=... python3 tools/e2e_splunk.py \
        [--mgmt https://127.0.0.1:8089] [--user admin] [--proxy-profile corporate] \
        [--insecure-loopback] [--skip-collect] [--scheduler-wait 0]

--insecure-loopback skips certificate verification for the *management* call
to 127.0.0.1/localhost only (a throwaway container with a self-signed
certificate).  It has no effect on the collector, which always verifies.
Exit status is non-zero if any check fails.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TA = "TA-splunk-release-inventory"
SA = "splunk_release_inventory_search"
INPUTS = [
    ("current", "splunk_current_releases", "uf_current", 21600, {}),
    ("previous", "splunk_previous_releases", "uf_previous", 86400, {}),
    ("lifecycle", "splunk_product_lifecycle", "uf_lifecycle", 86400, {}),
    ("advisories", "splunk_security_advisories", "uf_advisories", 21600,
     {"max_bulletins_per_run": "400", "max_run_seconds": "1800"}),
]
WRITERS = ["Activate generations", "Build catalogue", "Prune catalogue", "Build latest",
           "Build lifecycle", "Build advisories"]
SCHEDULED = WRITERS + ["Collector health", "Unreconciled manifests"]


class Splunk(object):
    def __init__(self, mgmt, user, password, insecure_loopback):
        self.mgmt = mgmt.rstrip("/")
        host = urllib.parse.urlsplit(self.mgmt).hostname
        ctx = ssl.create_default_context()
        if insecure_loopback:
            if host not in ("127.0.0.1", "localhost", "::1"):
                raise SystemExit("--insecure-loopback is only allowed for a loopback management URL")
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        self.set_user(user, password)

    def set_user(self, user, password):
        self.user = user
        self.auth = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()

    def call(self, path, data=None, method=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(self.mgmt + path, data=body, method=method)
        req.add_header("Authorization", self.auth)
        try:
            raw = self.opener.open(req, timeout=900).read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")
        try:
            return 200, json.loads(raw or b"{}")
        except ValueError:
            return 200, raw.decode("utf-8", "replace")

    def search(self, spl, app=SA, owner=None):
        """Run SPL; returns (rows, messages, failed)."""
        if not spl.lstrip().startswith("|"):
            spl = "search " + spl
        base = "/servicesNS/%s/%s" % (owner or self.user, app)
        code, out = self.call(base + "/search/jobs", {"search": spl, "output_mode": "json"})
        if code != 200:
            return [], [out], True
        return self._wait(base, out["sid"])

    def dispatch(self, name, app=SA):
        base = "/servicesNS/%s/%s" % (self.user, app)
        code, out = self.call(base + "/saved/searches/%s/dispatch" % urllib.parse.quote(name, safe=""),
                              {"output_mode": "json", "trigger_actions": "0"})
        if code != 200:
            return [], [out], True
        return self._wait(base, out["sid"])

    def _wait(self, base, sid):
        while True:
            content = self.call(base + "/search/jobs/%s?output_mode=json" % sid)[1]["entry"][0]["content"]
            if content["isDone"]:
                break
            time.sleep(1)
        msgs = ["%s: %s" % (m.get("type"), m.get("text")) for m in content.get("messages") or []]
        rows = self.call(base + "/search/jobs/%s/results?output_mode=json&count=0" % sid)[1]
        return (rows.get("results", []) if isinstance(rows, dict) else []), msgs, bool(content.get("isFailed"))


class Report(object):
    def __init__(self):
        self.rows = []

    def check(self, name, ok, detail=""):
        self.rows.append((name, bool(ok), detail))
        print("%-4s %s%s" % ("PASS" if ok else "FAIL", name, (" — " + str(detail)) if detail else ""), flush=True)
        return ok

    def note(self, text):
        print("NOTE " + text, flush=True)


def latest_run(sp, source_id, since):
    rows, _, _ = sp.search(
        '`uf_release_index` sourcetype="splunk:release:health" record_type="run" source_id="%s" _index_earliest=%d '
        "| sort 0 - _time | head 1 | table status error_code http_status record_count content_changed lost_state"
        % (source_id, since))
    return rows[0] if rows else None


def run_input(sp, rep, source_id, scheme, stanza, extra, proxy_profile, attempts=2, wait=420):
    """Enable (or re-trigger) one input and wait for its run health event."""
    base = "/servicesNS/nobody/%s/data/inputs/%s/%s" % (TA, scheme, stanza)
    args = dict(extra)
    if proxy_profile:
        args["proxy_profile"] = proxy_profile
    if args:
        sp.call(base, args)
    run = None
    for attempt in range(1, attempts + 1):
        since = int(time.time()) - 2
        sp.call(base + "/disable", {}, "POST")
        sp.call(base + "/enable", {}, "POST")
        deadline = time.time() + wait
        run = None
        while time.time() < deadline and run is None:
            time.sleep(5)
            run = latest_run(sp, source_id, since)
        if run and run.get("status") in ("success", "unchanged"):
            return run
        rep.note("%s attempt %d: %s" % (stanza, attempt, json.dumps(run)))
        if attempt < attempts:
            time.sleep(120)  # be polite to the vendor CDN; never hammer on a refusal
    return run


def collect(sp, rep, proxy_profile, only=()):
    for source_id, scheme, stanza, _interval, extra in INPUTS:
        if only and source_id not in only:
            continue
        run = run_input(sp, rep, source_id, scheme, stanza, extra, proxy_profile)
        # "unchanged" (HTTP 304) is healthy when the instance already holds this source.
        rep.check("input %s run" % stanza, run and run.get("status") in ("success", "unchanged"), json.dumps(run))
    if only and "current" not in only:
        return
    # A second run of an unchanged source must not publish a second snapshot.
    before, _, _ = sp.search('`uf_release_index` sourcetype="splunk:release:package" source_id="current" | stats dc(run_id) AS runs count')
    run = run_input(sp, rep, "current", "splunk_current_releases", "uf_current", {}, proxy_profile)
    after, _, _ = sp.search('`uf_release_index` sourcetype="splunk:release:package" source_id="current" | stats dc(run_id) AS runs count')
    rep.check("second run of uf_current is healthy", run and run.get("status") in ("success", "unchanged"), json.dumps(run))
    if run and (run.get("status") == "unchanged" or str(run.get("content_changed")).lower() in ("false", "0")):
        rep.check("unchanged content publishes no new snapshot", before == after, "%s -> %s" % (before, after))
    else:
        rep.note("second run reported content_changed=%s; snapshot counts %s -> %s"
                 % (run and run.get("content_changed"), before, after))
    rows, _, _ = sp.search('index=_internal source=*ta_splunk_release_inventory.log* '
                           '("Proxy-Authorization" OR "Authorization: " OR "password=" OR "sessionKey") | stats count')
    rep.check("no credential markers in the collector log", rows and rows[0]["count"] == "0", rows)
    rows, _, _ = sp.search('`uf_release_index` ("<html" OR "<!DOCTYPE" OR "Proxy-Authorization") | stats count')
    rep.check("no raw HTML or proxy headers in indexed events", rows and rows[0]["count"] == "0", rows)


def search_tier(sp, rep):
    rows, _, _ = sp.search('`uf_release_index` record_type="run" | stats latest(collector_id) AS c | table c')
    collector = rows[0]["c"] if rows else None
    rep.check("collector_id observed", bool(collector), collector)
    spl = "| makeresults count=4 | streamstats count AS n | eval collector_id=\"%s\", source_id=case(%s), " \
          "interval_seconds=case(%s), enabled=1 | table collector_id source_id interval_seconds enabled " \
          "| outputlookup uf_release_expected_inputs" % (
              collector,
              ", ".join('n=%d, "%s"' % (i + 1, s[0]) for i, s in enumerate(INPUTS)),
              ", ".join("n=%d, %d" % (i + 1, s[3]) for i, s in enumerate(INPUTS)))
    _, msgs, failed = sp.search(spl)
    rep.check("expected inputs lookup written", not failed, msgs if failed else "")

    for name in SCHEDULED:
        sp.call("/servicesNS/nobody/%s/saved/searches/%s" % (SA, urllib.parse.quote("uf_release - " + name, safe="")),
                {"disabled": "0"})
    for round_no in (1, 2):
        for name in WRITERS:
            rows, msgs, failed = sp.dispatch("uf_release - " + name)
            warn = [m for m in msgs if m.startswith(("WARN", "ERROR", "FATAL"))]
            rep.check("writer '%s' (round %d)" % (name, round_no), not failed and not warn,
                      "%d rows%s" % (len(rows), ("; " + "; ".join(warn)) if warn else ""))

    active, _, _ = sp.search("| inputlookup uf_release_active")
    by_source = dict((r["source_id"], r) for r in active)
    for source in ("current", "previous", "lifecycle"):
        rep.check("generation active for %s" % source, bool(by_source.get(source, {}).get("generation")))
    rep.check("advisory catalogue complete", by_source.get("advisories", {}).get("advisory_catalogue_complete") == "1")

    def count(spl):
        rows, _, failed = sp.search(spl)
        return -1 if failed or not rows else int(float(rows[0].get("n", -1)))

    n_events = count('`uf_release_index` sourcetype="splunk:release:package" record_type="package" | stats dc(record_id) AS n')
    n_cat = count("| inputlookup uf_release_catalogue | stats count AS n")
    rep.check("catalogue matches distinct indexed packages", n_cat > 0 and n_cat == n_events, "%d vs %d" % (n_cat, n_events))
    rep.check("latest lookup populated, none ambiguous",
              count("| inputlookup uf_release_latest | stats count AS n") > 0
              and count("| inputlookup uf_release_latest | stats sum(ambiguous) AS n") == 0)
    rep.check("latest: branch never above advertised without the flag", count(
        "| inputlookup uf_release_latest | where branch_sort_key > advertised_sort_key AND historical_above_advertised!=1 | stats count AS n") == 0)
    rep.check("lifecycle lookup populated", count("| inputlookup uf_release_lifecycle | stats count AS n") > 0)
    rep.check("lifecycle: no branch with final before normal end", count(
        "| inputlookup uf_release_lifecycle | where isnotnull(final_support_end) AND isnotnull(normal_support_end) "
        "AND final_support_end < normal_support_end | stats count AS n") == 0)
    rep.check("advisory rules populated", count("| inputlookup uf_release_advisories | stats count AS n") > 0)

    for name, want_empty in (("Unreconciled manifests", True), ("Collector health", True), ("Smoke test", False),
                             ("Advisory review queue", None), ("Compliance report", False),
                             ("Advisory matches detail", None)):
        rows, msgs, failed = sp.dispatch("uf_release - " + name)
        ok = not failed and (want_empty is None or (len(rows) == 0) == want_empty)
        rep.check("report '%s'" % name, ok, "%d rows%s" % (len(rows), ("; " + "; ".join(msgs)) if failed else ""))
        if name == "Smoke test":
            rep.check("smoke test: 4 sources, last run healthy",
                      len(rows) == 4 and all(r.get("last_status") in ("success", "unchanged") for r in rows),
                      dict((r.get("source_id"), r.get("last_status")) for r in rows))
        if name == "Compliance report":
            fixture, _, _ = sp.search("| inputlookup uf_inventory_fixture | stats dc(client_guid) AS n")
            rep.check("compliance: one row per fixture client", fixture and len(rows) == int(fixture[0]["n"]))
            rep.check("compliance: never a downgrade", all(
                not (r.get("advertised_currency") == "ahead_unverified" and r.get("recommendation") == "upgrade_available")
                for r in rows))
            rep.check("compliance: unknown arch gives unknown, not a guess", all(
                r.get("advertised_currency") == "unknown" for r in rows if not r.get("arch")))

    rows, _, failed = sp.search(
        '| makeresults | eval v=split("9.0.0,10.2.9,10.2.11,10.6.2,10.6.2.0,10.6.2.5", ",") | mvexpand v '
        "| eval k=`uf_version_sort_key(v)` | sort 0 k | stats list(v) AS order")
    order = rows[0]["order"] if rows else []
    rep.check("SPL version ordering is numeric",
              not failed and order[:3] == ["9.0.0", "10.2.9", "10.2.11"] and order[-1] == "10.6.2.5", order)
    rows, _, _ = sp.search('| makeresults | eval x="10.6.2", y="10.6.2.0", z="10.6.x" | eval a=`uf_version_sort_key(x)`, '
                           'b=`uf_version_sort_key(y)`, c=`uf_version_sort_key(z)` '
                           '| eval same=if(a==b, 1, 0), bad=if(isnull(c), 1, 0) | table same bad')
    rep.check("10.6.2 equals 10.6.2.0; invalid version gives null", rows and rows[0] == {"same": "1", "bad": "1"}, rows)
    rows, _, _ = sp.search('| inputlookup uf_release_advisories | eval bad=if(severity="null" OR cvss_version="null" '
                           'OR fixed_version="null" OR branch="null", 1, 0) | stats sum(bad) AS n')
    rep.check("no literal \"null\" strings in the advisory lookup", rows and rows[0].get("n") == "0", rows)


def rollback(sp, rep):
    def state():
        rows, _, _ = sp.search('| inputlookup uf_release_active | search source_id="current"')
        return rows[0] if rows else {}
    approvals_before, _, _ = sp.search("| inputlookup uf_release_approvals | stats count")
    s0 = state()
    seeded = False
    if not s0.get("previous_generation"):
        _, _, failed = sp.search('| `uf_release_rollback("current")`')
        rep.check("rollback with no previous generation is a no-op",
                  not failed and state().get("generation") == s0.get("generation") and state().get("pinned") == "0")
        # The source did not change between runs, so there is no real previous
        # generation.  Seed a marker to exercise the swap, pin and unpin logic.
        rep.note("no previous generation for 'current'; seeding a marker to exercise rollback")
        sp.search('| inputlookup uf_release_active | search source_id="current" | eval previous_generation="e2e-marker" '
                  "| outputlookup append=true key_field=_key uf_release_active")
        s0 = state()
        seeded = True
    _, msgs, failed = sp.search('| `uf_release_rollback("current")`')
    s1 = state()
    rep.check("rollback swaps to the previous generation and pins",
              not failed and s1.get("generation") == s0["previous_generation"] and s1.get("pinned") == "1", msgs if failed else "")
    sp.dispatch("uf_release - Activate generations")
    rep.check("pinned source is not re-promoted", state().get("generation") == s1.get("generation"))
    sp.search('| `uf_release_unpin("current")`')
    sp.dispatch("uf_release - Activate generations")
    s2 = state()
    rep.check("unpin restores the newest generation", s2.get("generation") == s0.get("generation") and s2.get("pinned") == "0", s2)
    if seeded:
        sp.search('| inputlookup uf_release_active | eval previous_generation=if(previous_generation="e2e-marker", null(), '
                  "previous_generation) | outputlookup uf_release_active")
    for name in ("Build catalogue", "Prune catalogue", "Build latest"):
        sp.dispatch("uf_release - " + name)
    n_latest, _, _ = sp.search("| inputlookup uf_release_latest | stats count AS n")
    rep.check("latest lookup intact after rollback and unpin", n_latest and int(n_latest[0]["n"]) > 0, n_latest)
    approvals_after, _, _ = sp.search("| inputlookup uf_release_approvals | stats count")
    rep.check("rollback never touches approvals", approvals_before == approvals_after)


def permissions(sp, rep, admin_user, admin_password):
    pw = "E2e-" + base64.b16encode(os.urandom(9)).decode() + "!a"
    for role in ("uf_release_writer", "uf_release_approver"):
        sp.call("/services/authorization/roles", {"name": role, "imported_roles": "user"})
    users = (("e2e_reader", "user"), ("e2e_writer", "uf_release_writer"), ("e2e_approver", "uf_release_approver"))
    for user, role in users:
        sp.call("/services/authentication/users/" + user, method="DELETE")
        sp.call("/services/authentication/users", {"name": user, "password": pw, "roles": role})
    probe_writer = '| inputlookup uf_release_latest | head 1 | outputlookup append=true key_field=_key uf_release_latest'
    probe_approver = ('| makeresults | eval os="e2e", arch="e2e", package_type="*", deployment_ring="e2e", approved_version="0.0.0", '
                      'expiry="2000-01-01", approver="e2e" | fields - _time | outputlookup append=true uf_release_approvals')
    try:
        def denied(user, spl):
            sp.set_user(user, pw)
            _, msgs, failed = sp.search(spl)
            return failed or any("permission" in m.lower() or "not allowed" in m.lower() for m in msgs)
        sp.set_user("e2e_reader", pw)
        rows, _, failed = sp.search("| inputlookup uf_release_latest | stats count AS n")
        rep.check("reader can read uf_release_latest", not failed and rows and int(rows[0]["n"]) > 0)
        _, _, failed = sp.dispatch("uf_release - Compliance report")
        rep.check("reader can run the Compliance report", not failed)
        rep.check("reader cannot write uf_release_latest", denied("e2e_reader", probe_writer))
        rep.check("reader cannot write approvals", denied("e2e_reader", probe_approver))
        rep.check("writer can write uf_release_latest", not denied("e2e_writer", probe_writer))
        rep.check("writer cannot write approvals", denied("e2e_writer", probe_approver))
        rep.check("approver can write approvals", not denied("e2e_approver", probe_approver))
        rep.check("approver cannot write uf_release_latest", denied("e2e_approver", probe_writer))
    finally:
        sp.set_user(admin_user, admin_password)
        sp.search('| inputlookup uf_release_approvals | search NOT os="e2e" | outputlookup uf_release_approvals')
        for user, _role in users:
            sp.call("/services/authentication/users/" + user, method="DELETE")


def scheduler(sp, rep, wait):
    if wait <= 0:
        rep.note("scheduler check skipped (--scheduler-wait 0)")
        return
    start = int(time.time())
    deadline = time.time() + wait
    done = {}
    while time.time() < deadline and len(done) < 4:
        time.sleep(30)
        rows, _, _ = sp.search('index=_internal sourcetype=scheduler app="%s" _index_earliest=%d '
                               '| stats latest(status) AS status BY savedsearch_name' % (SA, start))
        done = dict((r["savedsearch_name"], r["status"]) for r in rows)
    rep.check("scheduler ran the writer searches", len(done) >= 4 and all(v in ("success", "completed") for v in done.values()), done)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mgmt", default="https://127.0.0.1:8089")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--proxy-profile", default=None)
    ap.add_argument("--insecure-loopback", action="store_true")
    ap.add_argument("--skip-collect", action="store_true", help="reuse data already indexed")
    ap.add_argument("--only-input", action="append", default=[], metavar="SOURCE_ID",
                    help="collect only this source (repeatable): current, previous, lifecycle, advisories")
    ap.add_argument("--scheduler-wait", type=int, default=0, help="seconds to wait for scheduled runs (0 = skip)")
    args = ap.parse_args(argv)
    password = os.environ.get("SPLUNK_PASSWORD")
    if not password:
        raise SystemExit("set SPLUNK_PASSWORD in the environment")
    sp = Splunk(args.mgmt, args.user, password, args.insecure_loopback)
    rep = Report()
    code, info = sp.call("/services/server/info?output_mode=json")
    if code != 200:
        raise SystemExit("cannot reach splunkd: %s" % code)
    rep.note("Splunk %s on %s" % (info["entry"][0]["content"]["version"], args.mgmt))
    if not args.skip_collect:
        collect(sp, rep, args.proxy_profile, tuple(args.only_input))
    search_tier(sp, rep)
    rollback(sp, rep)
    permissions(sp, rep, args.user, password)
    scheduler(sp, rep, args.scheduler_wait)
    failed = [r for r in rep.rows if not r[1]]
    print("\n%d checks, %d failed" % (len(rep.rows), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
