# Compatibility matrix — 1.0.0

**Confirm** the target Splunk and embedded Python versions during deployment. Status key: **Verified** = exercised in this repository with evidence; **Expected** = by construction, not yet run; **Unverified** = needs a live test.

| Component | Target | Status | Evidence / notes |
|---|---|---|---|
| Collector Python | 3.7+ (standard library only) | Verified (static) | `vermin`: minimum 3.7. Tests run on CPython 3.13.18. |
| Splunk Enterprise HF 10.2+ (Python 3.13) | `python.required = 3.13` | Expected | Inputs set `python.required` and `python.version = python3`. AppInspect 4.4.0 cloud checks pass. |
| Splunk Enterprise HF 9.x (Python 3.9) | `python.version = python3` | Expected | `python.required` is ignored on releases that predate it; the code needs only 3.7+. Run `btool inputs list --debug` to confirm. |
| Splunk Cloud Victoria search tier | the single package, inputs left disabled | Unverified | The package now includes the collector scripts, which Cloud vetting will examine. AppInspect `cloud` tag: 0 failures. Cloud vetting has **not** been submitted. |
| KV Store | collections + lookups | Verified (single instance) | Writers and lookups ran on local Splunk Enterprise 10.6.2.5. Reader, `uf_release_writer` and `uf_release_approver` permissions verified there; Cloud is unverified. |
| SPL `printf("%05d")`, `mvmap`, `in()` | Splunk 8.0+ eval functions | Verified on 10.6.2.5 | Sort keys and advisory matching produce the expected results; confirm on the Cloud stack version. |
| Enterprise proxy (HTTP CONNECT) | explicit `http://` proxy, Basic auth optional | Verified | Real CONNECT proxy in tests (Basic auth, 407 path). Live TLS-inspecting proxy with added root CA reached all sources (see source evidence). |
| TLS inspection root (Zscaler-style) | `ca_bundle` added to system trust | Verified | Local CA tests. Python 3.13 strict X.509 requires the root to carry keyUsage. |
| HF OS | Linux (`fcntl` locks) | Verified | Windows uses an `msvcrt` lock fallback: **untested**. |
| Vendor page formats | as of 2026-12-05 | Partially verified | See `docs/source-evidence.md`. HTML is treated as changeable. |

## Data source assumptions

| Source | Assumption | Status |
|---|---|---|
| UF current downloads | Package URLs in attributes or `wget` text on `download.splunk.com` | Live parse from this container through an inspecting proxy: 21 packages, 6 OS families, 0 quarantined |
| UF previous releases | Single page, all branches | Live: about 14 MB, 1,591 packages, 0 quarantined. The default size cap for this input is 32 MiB. |
| Support policy | UF table headed "Splunk Universal Forwarder"; P3 column distinct | Live: 23 UF branches; columns `Version / Release Date / End of Support Date / End of P3 Support Date` |
| Advisory RSS | `application/xml`, about 30 newest items | Live: 30 items |
| Advisory archive | `/advisories`, single page | Live: 340 bulletins, no pagination. Pagination is still supported. |
| Bulletin pages | Product / Base Version / Affected Version / Fix Version table | Live sample parsed. See source evidence for the full sweep. |
