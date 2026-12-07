# Modular input parameters for licoryx_splunk_release_inventory.
# Shared parameters (all four schemes):
#   timeout_seconds          = <integer 5-300>  Per request timeout. Default 30.
#   max_retries              = <integer 0-10>   Retries for 429/5xx/network errors. Default 3.
#   proxy_profile            = <string>         [proxy:<name>] in release_inventory.conf, or "direct". Unknown names are rejected.
#   max_response_bytes       = <integer>        Larger responses are rejected. Default 8388608
#                                               (33554432 for splunk_previous_releases).
#   max_run_seconds          = <integer 60-3600> Bound on one run. Default 600.
#   full_refresh_hours       = <integer 1-2160> Force an unconditional fetch after N hours. Default 168.
#   collector_id             = <string>         Stable collector identifier. Default: server host.
#   additional_redirect_hosts = <csv>           Approved *.splunk.com redirect targets. Default empty.

[splunk_current_releases://<name>]
timeout_seconds = <integer>
max_retries = <integer>
proxy_profile = <string>
max_response_bytes = <integer>
max_run_seconds = <integer>
full_refresh_hours = <integer>
collector_id = <string>
additional_redirect_hosts = <string>
min_expected_packages = <integer>
* Snapshots with fewer packages are rejected as incomplete. Default 5.
required_os_families = <string>
* Comma separated OS families (linux, windows, macos, solaris, aix, freebsd)
* that must appear in a valid snapshot. Default linux,windows.

[splunk_previous_releases://<name>]
timeout_seconds = <integer>
max_retries = <integer>
proxy_profile = <string>
max_response_bytes = <integer>
max_run_seconds = <integer>
full_refresh_hours = <integer>
collector_id = <string>
additional_redirect_hosts = <string>
min_expected_packages = <integer>
* Default 20.
required_os_families = <string>

[splunk_product_lifecycle://<name>]
timeout_seconds = <integer>
max_retries = <integer>
proxy_profile = <string>
max_response_bytes = <integer>
max_run_seconds = <integer>
full_refresh_hours = <integer>
collector_id = <string>
additional_redirect_hosts = <string>
min_expected_rows = <integer>
* Fewer UF branches is rejected as incomplete. Default 2.
calendar_timezone = <string>
* UTC or a fixed offset such as +10:00. Recorded with each lifecycle record;
* date-only deadlines are evaluated through the end of the stated date.

[splunk_security_advisories://<name>]
timeout_seconds = <integer>
max_retries = <integer>
proxy_profile = <string>
max_response_bytes = <integer>
max_run_seconds = <integer>
full_refresh_hours = <integer>
collector_id = <string>
additional_redirect_hosts = <string>
max_bulletins_per_run = <integer>
* Bound on bulletin fetches per run. Default 25.
max_archive_pages_per_run = <integer>
* Bound on archive listing pages per run during backfill. Default 5.
revisit_days = <integer>
* Re-fetch each known bulletin after N days to detect revisions. Default 30.
min_feed_items = <integer>
* Feeds with fewer items are rejected. Default 1.
