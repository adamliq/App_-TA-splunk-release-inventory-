# Licoryx Splunk release inventory

One package, app ID `licoryx_splunk_release_inventory`, installed on both the search tier and one designated heavy forwarder.

Splunk app that answers, for each supported Universal Forwarder (UF) platform:

1. Which UF package is **currently advertised**?
2. What is the **newest published patch in each branch**?
3. Which **support limits** and **security advisories** apply to an installed version?

It collects vendor metadata only. It **never** downloads installers, installs software or changes Deployment Server classes.

| Package | Install on | What is used there |
|---|---|---|
| `licoryx_splunk_release_inventory-1.0.0.spl` | Search tier (one writer stack) | Dashboards, JSON extraction, KV Store collections and lookups, macros, scheduled reconciliation searches, health checks, compliance reports. Leave the inputs disabled here. |
| the same file | **One** designated heavy forwarder (HF) | Four disabled-by-default Python modular inputs, validation, checkpointing, logging, event emission. Enable the inputs here only. |

The same package carries both halves. The collector code is therefore present on the search tier, but it does nothing unless an input is enabled.

Built packages, `SHA256SUMS` and `release-manifest.json` are in [`dist/`](dist/). Builds are reproducible (`SOURCE_DATE_EPOCH`).

## Support-policy tables as CSV

`data/support-policy/` holds every table on the vendor support-policy page as CSV, exactly as published, with `index.csv` and a `_notes.txt` file per table that has footnotes. `python3 tools/support_policy_csv.py --out data/support-policy` refreshes it with one request; a refused or unparseable page leaves the existing files untouched. A daily scheduled task runs this and commits only when a table changed, so the git history of that folder is the change log. This is a reference copy and is not part of the app package.

## How it works

```
 vendor pages ──HTTPS via enterprise proxy──▶ HF modular inputs ──existing forwarding──▶ Splunk Cloud index
                                               │ validate, then publish               │
                                               │ snapshot + success manifest          ▼
                                               └ checkpoint per stanza        search tier: reconcile manifest
                                                                              ▶ activate generation ▶ KV lookups
                                                                              ▶ compliance vs. installed inventory
```

| Input (scheme) | Default interval | Source |
|---|---:|---|
| `splunk_current_releases` | 21,600 s | UF download page — advertised packages |
| `splunk_previous_releases` | 86,400 s | UF previous releases — every branch and older patch |
| `splunk_product_lifecycle` | 86,400 s | Software support policy — UF-scoped table only |
| `splunk_security_advisories` | 21,600 s | advisory.splunk.com RSS (discovery) + archive (backfill) + bulletins |

Key behaviours:

- **Package parsing**: URLs are taken from HTML attributes and visible `wget` text, entity- and escape-decoded, stripped of query/fragment, and accepted only for `https://download.splunk.com` (exact host). The filename version must match the path, the longest suffix wins, and signatures and checksums are excluded. Architectures are normalised (`x64`/`amd64`/`x86_64` → `x86_64`, `arm64`/`aarch64` → `arm64`, `x86` kept distinct) with raw labels preserved. Ambiguous packages are quarantined and counted.
- **Versions** are compared as integer tuples padded to four parts (`10.6.2` = `10.6.2.0` < `10.6.2.5`; `10.2.11` > `10.2.9`). Events carry a fixed-width `version_sort_key` so that SPL compares versions safely as strings. Versions are never compared lexically, and build hashes never imply order.
- **Lifecycle**: only tables scoped to the Universal Forwarder are read. GA, end of normal response targets and final (P3) end of support are kept separate. Missing dates stay null; an Enterprise date is never substituted.
- **Advisories**: one rule per advisory, product, platform and range, with the original wording, bounds, fixed version per branch, CVEs, CVSS and revision. UF applicability must be explicit. Anything ambiguous or unparsed becomes `needs_review`. A vendor "Unaffected Products" listing is recorded as not applicable.
- **Safe publication**: the collector validates first, then publishes the full snapshot followed by a manifest. A failed run publishes only a failed health event and keeps the last good checkpoint. The search tier activates a generation only after the manifest reconciles against distinct indexed record IDs, rejects older late runs, and keeps the previous generation for rollback.
- **Compliance** fields are independent: advertised and branch currency, major and minor lag, support phase, days to expiry, advisory matches, organisational approval and evidence freshness. Missing evidence gives `unknown`. A version above the catalogue is `ahead_unverified`, and a downgrade is never recommended. Architecture is never assumed.

## Repository layout

```
licoryx_splunk_release_inventory/        the app (bin/, default/, lookups/, README/*.spec, metadata/)
  bin/release_inventory/            http_client, packages, lifecycle, advisories, versions, state, events,
                                    collectors, modinput, config, htmlblocks, log, compliance (reference)
  default/                          inputs, props, collections, transforms, macros, savedsearches, data/ui (dashboards)
tests/{fixtures,unit,integration}/  offline, synthetic fixtures; 155 tests
tools/                              build.py, check_knowledge.py, gen_views.py (dashboards), source_discovery.py, sample_events.py,
                                    e2e_splunk.py (end-to-end check on a disposable test instance)
docs/                               runbook, compatibility, source evidence, validation record, sample events
```

## Develop

```sh
python3 -m pytest -q tests          # unit + integration (local TLS server, CONNECT proxy, protocol)
python3 tools/check_knowledge.py    # static cross-reference of macros/lookups/KV fields
python3 tools/build.py              # build + verify packaged config, write dist/ hashes and manifest
python3 tools/sample_events.py      # regenerate docs/sample-events from fixtures
SPLUNK_PASSWORD=... python3 tools/e2e_splunk.py --proxy-profile corporate   # TEST instance only
```

The collector uses only the Python standard library (minimum Python 3.7, checked with `vermin`), so it vendors no third-party code.

## Documentation

- [Runbook](docs/runbook.md): install, proxy and credentials, enable order, validation, rollback, recovery.
- [Compatibility matrix](docs/compatibility.md)
- [Source evidence](docs/source-evidence.md): live discovery results and what must still be confirmed from the HF.
- [Validation record](docs/validation-record.md): tests, AppInspect, and checks that are blocked or untested.
- [Sample events](docs/sample-events/)
- [Screenshots](docs/screenshots/) from the local Splunk run, including the five dashboards (Overview, Compliance, Releases and support, Security advisories, Collector health). The dashboards are generated by `python3 tools/gen_views.py`; edit the generator, not the XML.
- [CHANGELOG](CHANGELOG.md)

## Status

This is a 1.0.0 build with a full offline test suite and AppInspect results. The package was installed and run on a **local single-instance** Splunk Enterprise 10.6.2.5 trial against the live vendor sources ([screenshots](docs/screenshots/)). **It has not been deployed** to an HF or Splunk Cloud. Splunk Cloud vetting, the HF end-to-end run, the scheduled SPL on a live search head and full advisory coverage are **not** claimed. See the [validation record](docs/validation-record.md) for the remaining items.
