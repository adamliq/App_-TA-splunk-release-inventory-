# Vendor metadata collected on 2026-12-08 (UTC)

Fetched once from the public vendor pages with the app's own collector code and parsers, outside Splunk. This is a
reference copy for people to read. It is **not** part of the app package and is not loaded into any lookup.

| File | Contents | Source |
|---|---|---|
| `packages_current.csv` / `.json` | Universal Forwarder packages on the download page | `www.splunk.com/en_us/download/universal-forwarder.html` |
| `packages_previous.csv` / `.json` | Every older Universal Forwarder package | `www.splunk.com/en_us/download/previous-releases-universal-forwarder.html` |
| `advertised_per_platform.csv` | Advertised version per OS, architecture and package type | derived from the current page |
| `latest_per_branch.csv` | Newest patch per branch and platform | derived from both pages |
| `lifecycle.csv` / `.json` | Support dates per Universal Forwarder branch | `www.splunk.com/en_us/legal/splunk-software-support-policy.html` |
| `advisory_bulletins.csv` | One row per security bulletin, with whether it applies to the Universal Forwarder | `advisory.splunk.com` |
| `advisory_rules.csv` | Affected version ranges and fixed versions for Universal Forwarder advisories | bulletin pages |
| `advisory_reviews.csv` | Bulletin items the parser could not decide and a person must review | bulletin pages |
| `advisories.json`, `latest.json` | The same data with full detail | |

Package links were recorded, never followed: no installer was downloaded.

**Status: advisory files are partial.** The advisory index lists 340 bulletins; the bulletin pages are still being
fetched, so the three `advisory_*` files cover only the newest ones so far.
