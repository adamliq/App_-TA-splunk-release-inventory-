# HF-local settings for licoryx_splunk_release_inventory.
# Put overrides in $SPLUNK_HOME/etc/apps/licoryx_splunk_release_inventory/local/release_inventory.conf

[general]
ca_bundle = <path>
* Optional PEM bundle ADDED to the trust store for every profile, e.g. the
* enterprise Zscaler inspection root. Certificate and hostname verification
* can never be disabled.

[proxy:<name>]
proxy_url = <url>
* Required. http://host:port of the enterprise proxy (HTTP CONNECT). TLS to
* the vendor host is verified end to end inside the tunnel. https:// proxy
* URLs and embedded credentials are rejected.
username = <string>
* Optional. When set, the password is read from Splunk credential storage,
* realm "licoryx_splunk_release_inventory", this username. Omit for an
* unauthenticated proxy.
ca_bundle = <path>
* Optional PEM bundle for this profile (overrides [general] ca_bundle).
