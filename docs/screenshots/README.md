# Screenshots — local Splunk Enterprise 10.6.2.5 run (2026-12-05 UTC)

Captured from a throwaway single-instance trial container with the final 1.0.0 packages installed (fresh install, then in-place upgrade) and the four inputs run against the live vendor sources. The installed inventory is the **synthetic** fixture (`uf_inventory_fixture.csv`), not real hosts. See the [validation record](../validation-record.md#local-splunk-run) for what this run does and does not prove.

| File | Shows |
|---|---|
| `01-data-inputs.png` | Settings > Data inputs: the four TA schemes registered |
| `02-input-form-current.png` | `uf_current` edit form with validation help text |
| `03-input-form-advisories.png` | `uf_advisories` edit form |
| `04-health-events.png` | Run health events: first runs (200), later runs (304 `unchanged`), and the intermittent CDN refusals (403 `access_denied`) with their recoveries |
| `05-package-events.png` | Raw package events from `uf_current` |
| `06-smoke-test.png` | **Smoke test** report: last status per source |
| `07-active-generations.png` | `uf_release_active`: activated generations per source |
| `08-latest-per-branch.png` | `uf_release_latest` for linux/x86_64/tgz: newest patch per branch vs. advertised |
| `09-lifecycle.png` | `uf_release_lifecycle`: 23 UF branches, footnoted exceptions kept |
| `10-compliance-report.png` | **Compliance report** (left-hand columns) |
| `10b-compliance-decisions.png` | Compliance decision columns: current, behind, `ahead_unverified`, `unknown_platform` |
| `11-advisory-review-queue.png` | **Advisory review queue**: 10 records needing a human decision |
| `12-collector-health.png` | **Collector health** search: no alerts (empty is the healthy state) |
| `20-dashboard-overview.png` | **Overview** dashboard: advertised version, forwarders behind, advisory and support tiles, collector sources, forwarders needing attention |
| `21-dashboard-compliance.png` | **Compliance** dashboard: filters, tiles, branch and recommendation charts, per-forwarder table |
| `22-dashboard-releases.png` | **Releases and support** dashboard for linux/x86_64/tgz: newest patch per branch with support phase, packages, vendor support dates |
| `23-dashboard-advisories.png` | **Security advisories** dashboard: UF advisories, matched forwarders (none in the fixture), review queue |
| `24-dashboard-collector-health.png` | **Collector health** dashboard: sources, active generations, alerts, recent runs (shows the CDN `access_denied` refusals on `current`) |

Dashboards 20–24 were captured on 2026-12-07 UTC from the same instance.

| File | Shows |
|---|---|
| `25-dashboard-setup.png` | **Setup** page (2026-12-08, app `licoryx_splunk_release_inventory`): configuration links, inputs on the instance, last run per source with the action for each error |
