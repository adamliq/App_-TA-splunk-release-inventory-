# Changelog

## 1.0.0 — unreleased (build specification implementation)

### TA-splunk-release-inventory (heavy forwarder)
- Four modular inputs, all disabled by default: `splunk_current_releases`, `splunk_previous_releases`, `splunk_product_lifecycle` and `splunk_security_advisories`. Scheme discovery, external argument validation, XML streaming and clean exit, on a standard-library-only implementation of the protocol.
- Bounded HTTPS client. Verification is always on, with an optional enterprise CA bundle. An explicit proxy with optional Basic auth (credentials from `storage/passwords`) ignores environment proxy variables. Redirects are HTTPS only to approved hosts. Size, duration and retry limits apply; `Retry-After` is honoured for 429; 5xx and network errors back off with jitter. ETag and Last-Modified are supported, and login or interstitial pages are rejected.
- Package parser with exact-host validation, filename/path version check, longest-suffix match, exclusion of signatures and checksums, architecture normalisation, OS-variant capture (for example `freebsd14`) and quarantine counts.
- UF-scoped lifecycle parser. GA, normal end and final (P3) end are kept separate; footnoted exceptions are captured; missing dates are null.
- Advisory pipeline: RSS discovery, bounded archive backfill, periodic revisits, complete revision publication, sync summary, and DTD/entity rejection in XML. Per-range rules carry bounds, exclusions, platform constraints and fixed versions. Ambiguous or unparsed records are `needs_review`, and vendor "Unaffected Products" listings are honoured.
- Per-stanza locks, atomic checkpoints, first-run versus lost-state handling, disappearance flagged only after two complete snapshots, success manifests, and health events with safe error codes.

### splunk_release_inventory_search (search tier)
- Search-time JSON extraction. KV collections and lookups: `uf_release_catalogue`, `_active`, `_latest`, `_lifecycle`, `_advisories` and `_approvals` (organisation managed).
- Scheduled searches, shipped disabled and without alert actions:
  - manifest reconciliation and generation activation, which rejects late older runs and supports pinning and rollback;
  - catalogue build and prune;
  - latest materialisation, including tie and ambiguity flags and the historical-above-advertised flag;
  - lifecycle;
  - advisories, latest complete revision only.
- Collector health for expected inputs (missed intervals and stopped HF), unreconciled manifests, the advisory review queue, the smoke test, the compliance report and the advisory match detail.
- Inventory adapters: synthetic fixture (default), indexer `tcpin_connections` metrics, and Deployment Server REST. Upstream field names must be verified.

### Fixed after a local Splunk Enterprise 10.6.2.5 run
- `uf_support_warning` no longer concatenates a numeric macro directly (`.30` lexed as a decimal and broke the Compliance report).
- The Compliance report and Advisory matches detail start with ``| `uf_installed_inventory` ``; inventory adapters carry no leading pipe.
- `uf_release_advisories` `max_matches` is 1000, Splunk's maximum.
- Saved searches open in the statistics view.
- `tools/check_knowledge.py` now flags all four classes of defect.

### Engineering
- 125 offline tests: local TLS server with a strict-X.509 CA, real CONNECT proxy, protocol round-trips, labelled compliance fixtures, and packaging.
- Reproducible `.spl` build with packaged-configuration verification, `SHA256SUMS` and `release-manifest.json`.
- `tools/source_discovery.py` for stage-1 evidence capture from the HF.
