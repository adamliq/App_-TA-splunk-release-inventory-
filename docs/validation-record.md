# Validation record — 1.0.0

Date: 2026-12-05 (UTC). Environment: Linux build container, CPython 3.13.18, OpenSSL 3.0.13, plus a **local single-instance Splunk Enterprise 10.6.2.5 trial container** (see [Local Splunk run](#local-splunk-run)). No HF, enterprise proxy or Splunk Cloud stack was available.

## Release artefacts

| Package | SHA-256 | AppInspect 4.4.0 (`--mode precert --included-tags cloud`) |
|---|---|---|
| `TA-splunk-release-inventory-1.0.0.spl` | see `dist/SHA256SUMS` | error 0, **failure 0**, warning 3, skipped 1, success 92 |
| `splunk_release_inventory_search-1.0.0.spl` | see `dist/SHA256SUMS` | error 0, **failure 0**, warning 2, skipped 2, success 96 |

Full reports: `docs/evidence/*.appinspect.json`. Builds are reproducible: two consecutive builds give identical hashes, as asserted in the tests. The packaged configuration is verified after build: one top directory, no `local/`, no caches or tests, consistent versions, `check_for_updates` not disabled, every input `disabled = 1`, every scheduled search disabled, and no alert actions.

AppInspect warnings, accepted:
- TA: "Python files found" (an informational Python 2/3 notice; the code is Python 3 only). "Modular inputs in spec" (informational). "Custom conf without `[shclustering]`" (the TA runs on one HF, not an SHC).
- Search app: "contains collections.conf" (informational). "Private IP found": a false positive on version strings such as `10.6.2.5`.
- Skipped: no `app.manifest`. Generate one with `slim` if the publishing path requires it.

An earlier TA iteration failed `check_modular_inputs_python_required`. It is fixed by setting both `python.required = 3.13` and `python.version = python3`.

## Test results — `python3 -m pytest -q tests`: **125 passed**

| Build stage | Required proof | Covered by | Result |
|---|---|---|---|
| 1. Source discovery | Live captures through the target proxy | `tools/source_discovery.py`; see `docs/source-evidence.md` | **Partial**: run from the build container through an inspecting proxy, **not** from the HF |
| 2. Package discovery | wget/attribute duplicates parsed once; 10.2.11 > 10.2.9; 10.6.2.5 > 10.6.2; 10.6.2.0 = 10.6.2; Windows x86/x64 builds kept; signatures excluded | `tests/unit/test_versions.py`, `test_packages.py` | Pass. Also exact host, escapes, quarantine, ties and ambiguity, historical-above-advertised, OS variants. |
| 3. Lifecycle and security | normal→P3 and P3→expired boundaries; exceptions; revised advisories; exclusions; platform restrictions; unknown scope; fixed per branch | `test_lifecycle.py`, `test_advisories.py` | Pass. Also XXE/DTD rejection, malformed feed, range grammar, container images, unaffected sections. |
| 4. HF integration | scheme, validation, disabled defaults, proxy auth, CA failure, 304, 429, 5xx, login HTML, malformed feed, interrupted writes, restart, parallel stanzas, no leaked secrets | `tests/integration/test_modinput.py`, `test_http_client.py`, `test_collectors.py`, `test_packaging.py` | Pass, against a **local** TLS server and CONNECT proxy. **Also run inside splunkd** on the local instance (see below). |
| 5. Search integration | duplicate and late records, missing manifest, partial snapshot, disappearance, backfill, stale HF, rollback; failed runs cannot clear good records or approvals | Collector side: `test_collectors.py` (failed runs publish nothing and keep the checkpoint; disappearance needs 2 complete snapshots; bounded backfill and resume). SPL: `tools/check_knowledge.py` (static) | Collector side passes. **SPL executed** on the local instance against live data: activation, catalogue, prune, latest, lifecycle and advisories writers all succeed; Unreconciled manifests is empty. Duplicate/late/rollback SPL paths were **not** exercised live. |
| 6. Compliance | current, branch-current, behind, ahead, unknown arch, stale client, unapproved current, multiple advisories | `tests/unit/test_compliance.py` with `tests/fixtures/inventory/labels.csv` against the Python reference | Pass (Python reference). The SPL report **executes** on the local instance and gives the expected shape (current, behind, ahead_unverified, unknown_platform). Label-for-label parity was **not** checked: `labels.csv` assumes the synthetic catalogue and a fixed test clock. |
| 7. Packaging | unit tests, btool, AppInspect, clean installs | `tools/build.py`, AppInspect above | Tests and AppInspect pass. `btool check` clean and both packages install cleanly on Splunk Enterprise 10.6.2.5. |

Additional evidence:
- `vermin` reports a minimum of Python 3.7 for the collector.
- A live parser sweep over 340 advisory bulletins, the lifecycle page and both download pages (see source evidence).
- The proxy path through a real TLS-inspecting proxy (see source evidence) found and fixed a defect that a local mock could not show: the Host header was lost after `set_proxy`.

## Local Splunk run

A throwaway `splunk/splunk` container (Splunk Enterprise **10.6.2.5**, trial licence, single instance, network via this build container's TLS-inspecting egress proxy, with its root in `ca_bundle` and a `[proxy:corporate]` profile) was used to install both packages as built.

| Check | Result |
|---|---|
| Install both `.spl` files, `btool check` | Clean |
| Scheme registration and Settings > Data inputs forms | All four inputs listed and editable ([screenshots](screenshots/)) |
| REST validation | Unknown `proxy_profile` and `timeout_seconds=0` rejected |
| `uf_current` / `uf_previous` | success: 21 / 1,591 packages indexed |
| `uf_lifecycle` | First run `failed` with `access_denied` (HTTP 403 from the CDN), keeping no data. The retry succeeded: 23 UF branches. This confirms that the failure path publishes only a health event. |
| `uf_advisories` | success: 340 bulletins, 60 rules, 10 review records, `backfill_complete=true` |
| Writer searches | Activate 4 sources; catalogue 1,612; latest 134 (0 ambiguous, 0 historical-above-advertised); lifecycle 23; advisories 70 |
| Advisory matching (`mvmap`, `printf("%05d")`) | 9.0.0 matches 5 advisories; 9.4.18 and 10.6.2.5 match none |

Defects found **only** by running on Splunk, now fixed and guarded by `tools/check_knowledge.py`:

1. `uf_support_warning`: `"within_".30."_days"` lexes `.30` as a decimal, which broke the Compliance report (`Expected )`). The fix uses `tostring()`.
2. Compliance report and Advisory matches detail began with a macro that expanded to `| inputlookup`. Splunk prepends `search` to such saved searches, so both failed at dispatch. They now start with ``| `uf_installed_inventory` ``, and adapters carry no leading pipe.
3. `max_matches = 10000` on `uf_release_advisories` exceeds Splunk's limit (1000) and was ignored with a warning. It is now 1000.
4. Reports opened as a meaningless chart. The app now defaults to the statistics view.

Not shown by this run: a separate HF forwarding to a Cloud search tier, the enterprise proxy, SHC/Cloud KV permissions with the `uf_release_writer` and `uf_release_approver` roles (the run used `admin`), and scheduled (rather than dispatched) execution.

## Blocked or untested — do not claim

| Item | Why | How to close |
|---|---|---|
| Stage 1 from the designated HF via the enterprise proxy | No HF or enterprise proxy access | Runbook §2.3. Record results in `docs/source-evidence.md`. |
| Modular inputs on the **designated HF** with proxy credentials from `storage/passwords` | Local run used an unauthenticated proxy profile | Install on a test HF, then run `splunk btool inputs list --debug` and enable `uf_current`. |
| SPL on the Cloud search tier: scheduled writers, KV permissions per role, late/duplicate runs, rollback and unpin macros | Only dispatched as `admin` on a local single instance | Runbook §3–5 on a test stack. Compare the compliance report with `labels.csv` using the fixture inventory. |
| Inventory adapters `tcpin` and `ds` | Upstream field names unverified | Verify the field names, then override `uf_installed_inventory`. |
| Windows HF (msvcrt lock path) | Linux only | Test on a Windows HF if one is targeted. |
| Splunk Cloud vetting and approval | Not submitted | Submit via the Cloud app vetting process. |
| Full advisory coverage over time, and feed revision behaviour | Single-day observation | Monitor `sync_summary` and the review queue after deployment. |
| End-to-end success | None of the above integrated runs happened | — |
