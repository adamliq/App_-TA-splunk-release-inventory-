# Validation record — 1.0.0

Date: 2026-12-05 (UTC). Environment: Linux build container, CPython 3.13.18, OpenSSL 3.0.13. **No Splunk instance was available.**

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
| 4. HF integration | scheme, validation, disabled defaults, proxy auth, CA failure, 304, 429, 5xx, login HTML, malformed feed, interrupted writes, restart, parallel stanzas, no leaked secrets | `tests/integration/test_modinput.py`, `test_http_client.py`, `test_collectors.py`, `test_packaging.py` | Pass, against a **local** TLS server and CONNECT proxy. Not run inside splunkd. |
| 5. Search integration | duplicate and late records, missing manifest, partial snapshot, disappearance, backfill, stale HF, rollback; failed runs cannot clear good records or approvals | Collector side: `test_collectors.py` (failed runs publish nothing and keep the checkpoint; disappearance needs 2 complete snapshots; bounded backfill and resume). SPL: `tools/check_knowledge.py` (static) | **Collector side passes. SPL not executed.** |
| 6. Compliance | current, branch-current, behind, ahead, unknown arch, stale client, unapproved current, multiple advisories | `tests/unit/test_compliance.py` with `tests/fixtures/inventory/labels.csv` against the Python reference | Pass (Python reference). The SPL equivalent was **not executed**. |
| 7. Packaging | unit tests, btool, AppInspect, clean installs | `tools/build.py`, AppInspect above | Tests and AppInspect pass. **btool and clean installs not run.** |

Additional evidence:
- `vermin` reports a minimum of Python 3.7 for the collector.
- A live parser sweep over 340 advisory bulletins, the lifecycle page and both download pages (see source evidence).
- The proxy path through a real TLS-inspecting proxy (see source evidence) found and fixed a defect that a local mock could not show: the Host header was lost after `set_proxy`.

## Blocked or untested — do not claim

| Item | Why | How to close |
|---|---|---|
| Stage 1 from the designated HF via the enterprise proxy | No HF or enterprise proxy access | Runbook §2.3. Record results in `docs/source-evidence.md`. |
| Modular inputs running under splunkd (scheme registration, UI forms, `storage/passwords` lookup via `splunk.rest`) | No Splunk instance | Install on a test HF, then run `splunk btool inputs list --debug` and enable `uf_current`. |
| All SPL: scheduled writers, `printf("%05d")`, `mvmap` advisory matching, KV writes and permissions, generation activation, prune and rollback macros | No search head | Runbook §3–5 on a test stack. Compare the compliance report with `labels.csv` using the fixture inventory. |
| Inventory adapters `tcpin` and `ds` | Upstream field names unverified | Verify the field names, then override `uf_installed_inventory`. |
| Windows HF (msvcrt lock path) | Linux only | Test on a Windows HF if one is targeted. |
| Splunk Cloud vetting and approval | Not submitted | Submit via the Cloud app vetting process. |
| Full advisory coverage over time, and feed revision behaviour | Single-day observation | Monitor `sync_summary` and the review queue after deployment. |
| End-to-end success | None of the above integrated runs happened | — |
