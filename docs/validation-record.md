# Validation record — 1.0.0

Date: 2026-12-05 (UTC). Environment: Linux build container, CPython 3.13.18, OpenSSL 3.0.13, plus a **local single-instance Splunk Enterprise 10.6.2.5 trial container** (see [Local Splunk run](#local-splunk-run)). No HF, enterprise proxy or Splunk Cloud stack was available.

## Release artefacts

| Package | SHA-256 | AppInspect 4.4.0 (`--mode precert --included-tags cloud`) |
|---|---|---|
| `licoryx_splunk_release_inventory-1.0.0.spl` (single package: collector, search-tier objects and dashboards) | see `dist/SHA256SUMS` | error 0, **failure 0**, warning 5, skipped 2, success 122 |

Full reports: `docs/evidence/*.appinspect.json`. Builds are reproducible: two consecutive builds give identical hashes, as asserted in the tests. The packaged configuration is verified after build: one top directory, no `local/`, no caches or tests, consistent versions, `check_for_updates` not disabled, every input `disabled = 1`, every scheduled search disabled, and no alert actions.

AppInspect warnings, accepted:
- TA: "Python files found" (an informational Python 2/3 notice; the code is Python 3 only). "Modular inputs in spec" (informational). "Custom conf without `[shclustering]`" (the TA runs on one HF, not an SHC).
- Search app: "contains collections.conf" (informational). "Private IP found": a false positive on version strings such as `10.6.2.5`.
- Skipped: no `app.manifest`. Generate one with `slim` if the publishing path requires it.

An earlier TA iteration failed `check_modular_inputs_python_required`. It is fixed by setting both `python.required = 3.13` and `python.version = python3`.

## Test results — `python3 -m pytest -q tests`: **155 passed**

| Build stage | Required proof | Covered by | Result |
|---|---|---|---|
| 1. Source discovery | Live captures through the target proxy | `tools/source_discovery.py`; see `docs/source-evidence.md` | **Partial**: run from the build container through an inspecting proxy, **not** from the HF |
| 2. Package discovery | wget/attribute duplicates parsed once; 10.2.11 > 10.2.9; 10.6.2.5 > 10.6.2; 10.6.2.0 = 10.6.2; Windows x86/x64 builds kept; signatures excluded | `tests/unit/test_versions.py`, `test_packages.py` | Pass. Also exact host, escapes, quarantine, ties and ambiguity, historical-above-advertised, OS variants. |
| 3. Lifecycle and security | normal→P3 and P3→expired boundaries; exceptions; revised advisories; exclusions; platform restrictions; unknown scope; fixed per branch | `test_lifecycle.py`, `test_advisories.py` | Pass. Also XXE/DTD rejection, malformed feed, range grammar, container images, unaffected sections. |
| 4. HF integration | scheme, validation, disabled defaults, proxy auth, CA failure, 304, 429, 5xx, login HTML, malformed feed, interrupted writes, restart, parallel stanzas, no leaked secrets | `tests/integration/test_modinput.py`, `test_http_client.py`, `test_collectors.py`, `test_packaging.py` | Pass, against a **local** TLS server and CONNECT proxy. **Also run inside splunkd** on the local instance (see below). |
| 5. Search integration | duplicate and late records, missing manifest, partial snapshot, disappearance, backfill, stale HF, rollback; failed runs cannot clear good records or approvals | Collector side: `test_collectors.py` (failed runs publish nothing and keep the checkpoint; disappearance needs 2 complete snapshots; bounded backfill and resume). SPL: `tools/check_knowledge.py` (static) | Collector side passes. **SPL executed** on the local instance against live data: activation, catalogue, prune, latest, lifecycle and advisories writers all succeed; Unreconciled manifests is empty. Duplicate/late/rollback SPL paths were **not** exercised live. |
| 6. Compliance | current, branch-current, behind, ahead, unknown arch, stale client, unapproved current, multiple advisories | `tests/unit/test_compliance.py` with `tests/fixtures/inventory/labels.csv` against the Python reference | Pass (Python reference). The SPL report **executes** on the local instance and gives the expected shape (current, behind, ahead_unverified, unknown_platform). Label-for-label parity was **not** checked: `labels.csv` assumes the synthetic catalogue and a fixed test clock. |
| 7. Packaging | unit tests, btool, AppInspect, clean installs | `tools/build.py`, AppInspect above | Tests and AppInspect pass. `btool check` clean and the package installs cleanly on Splunk Enterprise 10.6.2.5. |

Additional evidence:
- `vermin` reports a minimum of Python 3.7 for the collector.
- A live parser sweep over 340 advisory bulletins, the lifecycle page and both download pages (see source evidence).
- The proxy path through a real TLS-inspecting proxy (see source evidence) found and fixed a defect that a local mock could not show: the Host header was lost after `set_proxy`.

## Local Splunk run

A throwaway `splunk/splunk` container (Splunk Enterprise **10.6.2.5**, trial licence, single instance) was used twice on 2026-12-05. Outbound traffic went through this build container's TLS-inspecting egress proxy, with its root in `ca_bundle` and an unauthenticated `[proxy:corporate]` profile. The second run started from a **fresh container**, installed the packages, then **upgraded both in place** to the final build and ran `tools/e2e_splunk.py`. Final result: every check passes (51 search-tier, rollback and permission checks in the last pass, plus the collection and scheduler checks in the passes before it). The only failures along the way were the CDN refusals described below.

| Check | Result |
|---|---|
| Fresh install of both `.spl` files, `btool check`, in-place upgrade | Clean |
| Dashboards (five Simple XML views and the app navigation) | All five render on 10.6.2.5 with no panel errors or search warnings against live collector data and the synthetic inventory ([screenshots 20–24](screenshots/)). Filters and drilldowns were not clicked through. |
| Single combined package (2026-12-07) | The two earlier apps were merged into one. On the same instance the old search app was removed, the combined package installed and Splunk restarted: `tools/e2e_splunk.py --skip-collect` passes 50 of 51 checks (the one failure is a CDN `access_denied` on `previous`), and all five dashboards render with no panel errors. The app was then renamed to `licoryx_splunk_release_inventory`, installed as a new app in place of the old one, and the same checks repeated with the same result (50 of 51; `current` and `previous` showed CDN `access_denied`). The collector inputs were **not** re-run under the new app ID. Not tested: a fresh container with only this package, and a split search head / heavy forwarder pair. |
| Setup page (2026-12-08) | Renders on 10.6.2.5 with no panel errors. All ten links and the row drilldown were opened and reached the intended Settings screens (HTTP 200); inputs were not edited through them. ([screenshot 25](screenshots/)) |
| Scheme registration and Settings > Data inputs forms | All four inputs listed and editable ([screenshots](screenshots/)) |
| REST validation | Unknown `proxy_profile` and `timeout_seconds=0` rejected |
| `uf_current` / `uf_previous` | success: 21 / 1,591 packages. Later runs: HTTP 304, `unchanged`, no new snapshot |
| `uf_lifecycle` | success: 23 UF branches (after CDN refusals, see below) |
| `uf_advisories` | success: 340 bulletins, 60 rules, 10 review records, `backfill_complete=true`; later runs 304 with nothing pending |
| Failure path | A CDN refusal (HTTP 403, `access_denied`) published only a failed health event; lookups and generations were untouched and Collector health flagged the source until it recovered |
| Writer searches, run twice | Activate 4 sources; catalogue 1,612 = distinct indexed packages; latest 134 (0 ambiguous); lifecycle 23; advisories 70; no warnings; second round idempotent |
| Reports | Unreconciled manifests empty; Collector health empty when all sources are healthy; Compliance report one row per fixture client, never a downgrade, unknown architecture stays unknown |
| SPL version logic | Numeric ordering; `10.6.2` = `10.6.2.0`; invalid version gives null |
| Advisory matching (`mvmap`, `printf("%05d")`) | 9.0.0 matches 5 advisories; 9.4.18 and 10.6.2.5 match none |
| Rollback | No-op without a previous generation. With a seeded previous generation: swap and pin, Activate does not re-promote, unpin restores the newest generation; approvals untouched. (The sources did not change between runs, so no real second generation existed.) |
| Role permissions | Reader: reads lookups and runs the Compliance report, cannot write. `uf_release_writer`: writes catalogue lookups, not approvals. `uf_release_approver`: writes approvals, not catalogue lookups |
| Scheduler | With the scheduled searches enabled, Splunk's scheduler ran Activate generations, Build catalogue, Prune catalogue, Build latest and Build lifecycle on their cron schedules with status `success` |

**Vendor CDN refusals.** During the day the CDN in front of `www.splunk.com` intermittently answered HTTP 403 to this sandbox for the support-policy page and, after repeated test runs, for the download page too. The collector handled each refusal as designed. Whether the designated HF's egress sees the same must be checked in build stage 1; see the runbook recovery table.

Defects found **only** by running on Splunk, now fixed and guarded by `tools/check_knowledge.py` or `tools/e2e_splunk.py`:

1. `uf_support_warning`: `"within_".30."_days"` lexes `.30` as a decimal, which broke the Compliance report. The fix uses `tostring()`.
2. Compliance report, Advisory matches detail and the rollback/unpin macros began with `| inputlookup` inside a macro. Splunk prepends `search` to a search that does not start with a pipe, so they failed. Callers now write ``| `macro` `` and no macro starts with a pipe.
3. `max_matches = 10000` on `uf_release_advisories` exceeds Splunk's limit (1000) and was ignored. It is now 1000, and a rule set at the limit gives advisory status `unknown`.
4. Reports opened as a meaningless chart. The app now defaults to the statistics view.
5. JSON `null` arrives at search time as the string `"null"`. Build advisories stored it for severity and CVSS fields and logged a KV Store warning. The writers now clear it.

Defects found by an independent review of the collector, each fixed with a regression test (`tests/unit/test_review_regressions.py`): login-page false positives on advisory titles; bulletins stranded after a feed 304; infinite recursion in `parse_date`; DTD check bypass via UTF-16; one bad bulletin aborting the run; proxy 407 on CONNECT retried as a network error; unhandled truncated responses; severity taken from unrelated page text; legacy `intel` label assumed 64-bit; configuration errors surfacing as `internal_error`; locale-dependent stream encoding. See the changelog.

Not shown by these runs: a separate HF forwarding to a Cloud search tier, the enterprise proxy and its credentials, SHC or Cloud KV behaviour, a real second generation for rollback, and label-for-label parity of the SPL report with `labels.csv`.

## Blocked or untested — do not claim

| Item | Why | How to close |
|---|---|---|
| Stage 1 from the designated HF via the enterprise proxy | No HF or enterprise proxy access | Runbook §2.3. Record results in `docs/source-evidence.md`. |
| Modular inputs on the **designated HF** with proxy credentials from `storage/passwords` | Local run used an unauthenticated proxy profile | Install on a test HF, then run `splunk btool inputs list --debug` and enable `uf_current`. |
| SPL on the Cloud search tier: KV permissions per role, late or duplicate runs, rollback with a real previous generation | Verified only on a local single instance | Runbook §3–5 on a test stack. Compare the compliance report with `labels.csv` using the fixture inventory. |
| Inventory adapters `tcpin` and `ds` | Upstream field names unverified | Verify the field names, then override `uf_installed_inventory`. |
| Windows HF (msvcrt lock path) | Linux only | Test on a Windows HF if one is targeted. |
| Splunk Cloud vetting and approval | Not submitted | Submit via the Cloud app vetting process. |
| Full advisory coverage over time, and feed revision behaviour | Single-day observation | Monitor `sync_summary` and the review queue after deployment. |
| End-to-end success | None of the above integrated runs happened | — |
