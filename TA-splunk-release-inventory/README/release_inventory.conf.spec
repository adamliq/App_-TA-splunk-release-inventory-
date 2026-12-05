# HF-local settings for TA-splunk-release-inventory.
# Put overrides in $SPLUNK_HOME/etc/apps/TA-splunk-release-inventory/local/release_inventory.conf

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
* realm "TA-splunk-release-inventory", this username. Omit for an
* unauthenticated proxy.
ca_bundle = <path>
* Optional PEM bundle for this profile (overrides [general] ca_bundle).
