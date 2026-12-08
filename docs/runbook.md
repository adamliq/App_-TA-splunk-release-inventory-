# Runbook — licoryx_splunk_release_inventory 1.0.0

Values below marked **CONFIRM** are proposed defaults that must be agreed during deployment: target Splunk and embedded Python versions, the approved index, the proxy trust bundle, the search stack owner and the inventory field mappings.

## 0. Prerequisites

| Item | Default / placeholder | Owner |
|---|---|---|
| Index | `splunk_release_inventory` (**CONFIRM**; provision in Splunk Cloud) | Splunk Cloud admin |
| Designated HF | one HF with existing forwarding to Splunk Cloud Victoria | Platform |
| Outbound | TCP 443 to `www.splunk.com`, `advisory.splunk.com` via the enterprise proxy | Network |
| Trust | enterprise / Zscaler inspection root PEM on the HF (**CONFIRM**) | Security |
| Writer search stack | exactly **one** stack runs the writer searches (**CONFIRM**) | Search owner |
| Roles | `uf_release_writer` (owns writer searches), `uf_release_approver` (maintains approvals) | Splunk admin |

The HF never needs `download.splunk.com`: package links are parsed and never followed. Any extra redirect host must be approved and set in `additional_redirect_hosts`; only `*.splunk.com` names are accepted.

## 1. Search tier (install first)

1. Install `licoryx_splunk_release_inventory-1.0.0.spl` (verify the hash against `dist/SHA256SUMS`). Leave the four data inputs disabled on the search tier.
2. If the index name differs, override the macro in `local/macros.conf`:
   ```ini
   [uf_release_index]
   definition = index=<approved_index>
   ```
3. Create the role `uf_release_writer` and assign it to the service account that will **own** the writer searches. Create `uf_release_approver` for the people who maintain approvals. Report users need only read access.
4. Check lookup permissions. As a report user, `| inputlookup uf_release_latest` should return no error (empty is fine) and `| outputlookup uf_release_latest` should be denied.
5. Edit `lookups/uf_release_expected_inputs.csv` (Lookup Editor or `outputlookup`). Set `collector_id` to the HF's collector ID, which is the server host unless the input sets `collector_id`. Set `enabled=1` for each input you will enable.
6. Keep every scheduled search disabled, with no alert actions, until step 3 of rollout.

> Two search stacks sharing indexers do **not** share KV Store data. Choose one writer stack per catalogue and per alert owner. The other stack may read events but must not run the writer searches.

## 2. Heavy forwarder

1. Install the same `licoryx_splunk_release_inventory-1.0.0.spl`. All inputs ship `disabled = 1`. The scheduled searches in the package also ship disabled; leave them disabled on the HF.
2. **Proxy and trust**: create `$SPLUNK_HOME/etc/apps/licoryx_splunk_release_inventory/local/release_inventory.conf`:
   ```ini
   [general]
   ca_bundle = /opt/splunk/etc/auth/corp-inspection-root.pem

   [proxy:corporate]
   proxy_url = http://proxy.corp.example:8080
   username = svc_uf_release        ; omit for an unauthenticated proxy
   ```
   Store the proxy password in Splunk credential storage. Never put it in a `.conf` file:
   ```sh
   # REST endpoint storage/passwords; read the secret from a protected file, not the command line.
   curl -u admin --cacert <splunkd CA per your TLS config> \
       https://localhost:8089/servicesNS/nobody/licoryx_splunk_release_inventory/storage/passwords \
       -d name=svc_uf_release -d realm=licoryx_splunk_release_inventory \
       --data-urlencode password@/root/uf_proxy_secret && shred -u /root/uf_proxy_secret
   ```
   The collector reads it as `realm:username` (`licoryx_splunk_release_inventory:svc_uf_release:`).
   - **Direct mode**: `proxy_profile = direct`, or leave it unset. Environment `*_proxy` variables are ignored in every mode.
   - **Unauthenticated proxy**: a profile without `username`.
   - Certificate and hostname verification cannot be disabled. A missing inspection root shows up as `error_code=tls_verification_failed`.
3. **Stage 1 discovery** (required before declaring the inputs operational). Run this from the HF:
   ```sh
   $SPLUNK_HOME/bin/splunk cmd python3 tools/source_discovery.py --out /tmp/uf-discovery \
       --proxy-url http://proxy.corp.example:8080 --ca-bundle /opt/splunk/etc/auth/corp-inspection-root.pem \
       [--proxy-user svc_uf_release --proxy-password-env UF_PROXY_PW]
   ```
   Record `discovery-record.json` in `docs/source-evidence.md`: UTC time, status, content type, final URL, platform coverage and feed item count. Promote sanitised captures to `tests/fixtures/` where useful.
4. Configure the inputs in Splunk Web (**Settings > Data inputs**, one form per scheme) or in `local/inputs.conf`:
   ```ini
   [splunk_current_releases://uf_current]
   disabled = 0
   index = splunk_release_inventory
   interval = 21600
   timeout_seconds = 30
   max_retries = 3
   proxy_profile = corporate
   ```
   Repeat for `uf_previous` (86400), `uf_lifecycle` (86400) and `uf_advisories` (21600). Validation rejects unknown proxy profiles, out-of-range numbers and unapproved redirect hosts.
5. **Enable in order**: `uf_current` and `uf_previous` first. When both show `success` in health, enable `uf_lifecycle`, then `uf_advisories`.

Logs go to `$SPLUNK_HOME/var/log/splunk/ta_splunk_release_inventory.log`, which is redacted. Checkpoints go to the modular input checkpoint directory, as one JSON file and one lock file per stanza.

## 3. Validate the data path

1. Run the **`uf_release - Smoke test`** report. It shows observed sources only.
2. Enable **`uf_release - Activate generations`**, then **`uf_release - Build catalogue`**, **`uf_release - Prune catalogue`**, **`uf_release - Build latest`** and **`uf_release - Build lifecycle`**. Owner: the `uf_release_writer` account.
3. Confirm that each source has a manifest and that `| inputlookup uf_release_active` shows a generation for `current`, `previous` and `lifecycle`. **`uf_release - Unreconciled manifests`** must be empty.
4. Reconcile representative package URLs in `uf_release_catalogue` against the vendor pages by hand: one per OS family.
5. Enable **`uf_release - Build advisories`**. Until `backfill_complete=true` and `catalogue_complete=true` appear in the latest `sync_summary` event, advisory status stays `unknown`, not `none_found`. Work through **`uf_release - Advisory review queue`**.

> **Index retention.** `Build advisories` rebuilds from indexed bulletin revisions (`-5y`). Retention must cover advisory history, or the TA checkpoint must be reset to re-backfill (see section 6). Package and lifecycle generations are rebuilt from the last 30 days. A full refresh is forced every `full_refresh_hours` (168 by default), so an active generation is never older than that.

## 4. Inventory and reports

1. The `uf_installed_inventory` macro ships pointing at the **synthetic** fixture. First run **`uf_release - Compliance report`** against it and check the unknown and stale cases: unknown architecture, unknown package type, stale client, version ahead of the catalogue.
2. Load a small real sample. Then override `uf_installed_inventory` in `local/macros.conf` to use `uf_installed_inventory_tcpin`, `uf_installed_inventory_ds`, or your own adapter that ends in `` `uf_inventory_normalise` ``. **Verify upstream field names first**: client GUID, hostname, version, build, OS, architecture, package type, deployment ring and last phone-home. Heavy forwarders must be excluded.
3. Maintain `uf_release_approvals` (approvers only). Fields are `os, arch, package_type` (or `*`), `deployment_ring, approved_version, expiry (YYYY-MM-DD), approver`.
4. Enable **`uf_release - Collector health`** and route its alert through the approved process. It fires after two missed intervals, and also when an expected input has never reported, for example because the HF stopped.

Calendar timezone: `uf_today` uses the search owner's timezone. Set the writer and report accounts to the documented calendar timezone (UTC by default). Support warnings default to 90, 60 and 30 days (`uf_support_warn_days_1..3`).

### Dashboards
The **Setup** page links to every configuration screen named in sections 1 and 2 and explains the last error per source. Its input links act on the instance you are signed in to, so open it on the heavy forwarder to configure the inputs.

The app opens on **Overview**. **Compliance** filters the per-forwarder report; **Releases and support** shows the newest patch per branch for a chosen platform; **Security advisories** holds the review queue; **Collector health** is the first place to look when a tile turns red. All panels are read-only and use the same inventory macro as the reports, so they show the synthetic fixture until `uf_installed_inventory` is pointed at a verified source.

## 5. Rollback

1. Disable the inputs on the HF and the writer searches on the search tier.
2. Switch to the previous validated generation. This pins the source so that activation does not re-promote it:
   ```spl
   | `uf_release_rollback("current")`
   ```
   The leading pipe is required. Then run `Build catalogue` and `Build latest`. To resume: `` | `uf_release_unpin("current")` ``, then `Activate generations`.
3. If required, restore the prior app packages.
4. **Preserve** checkpoints (`$SPLUNK_HOME/var/lib/splunk/modinputs/...`), indexed history and `uf_release_approvals`. No rollback step writes to approvals.
5. Revalidate (section 3) before resuming.

## 6. Recovery

| Symptom | Action |
|---|---|
| `error_code=tls_verification_failed` | Install or point `ca_bundle` at the inspection root. Never disable verification. |
| `proxy_auth_required` | Check the credential in `storage/passwords` (realm `licoryx_splunk_release_inventory`). A refused CONNECT is never retried within a run, to avoid locking the account. |
| `proxy_access_denied` | The proxy refused the tunnel (401/403 on CONNECT). Ask the proxy team to allow `www.splunk.com` and `advisory.splunk.com` for the HF. |
| `access_denied` (HTTP 403 from the site) | The vendor CDN refused the request. This has been seen intermittently on the support-policy page. The last good data is kept and the next interval retries; if it persists from the HF's egress, raise it with the proxy team or Splunk. Do not work around it by changing the User-Agent. |
| `incomplete_snapshot` / `required_os_missing` | The page changed or a login or interstitial page was served. The last good data is retained. Run discovery and compare. |
| Quarantine reason `ambiguous_arch_label` | A legacy package label (`intel`, `64`) on an OS where its meaning is not certain (for example legacy Linux `intel`). It is not assumed to be 64-bit. No action unless such a platform is in scope. |
| `response_too_large` | Raise `max_response_bytes` for that input (the limit is 64 MiB). |
| `uf_scope_not_found` | The support-policy layout changed. Run discovery and update the column synonyms in `lifecycle.py`. |
| `stanza_locked` | An overlapping run is in progress. This is transient. |
| KV Store lost on the search tier | Re-enable the writer searches. They rebuild from indexed snapshots (activation: 7 days; catalogue and lifecycle: 30 days; advisories: 5 years). |
| Checkpoint lost on the HF | Handled automatically: an unconditional fetch, full snapshots, and `lost_state=true` in health. To force a full advisory re-backfill, delete only that stanza's checkpoint file. |
