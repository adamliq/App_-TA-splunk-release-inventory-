#!/usr/bin/env python3
"""Generate the app's Simple XML dashboards and navigation.

The dashboards share status colours, panel options and base searches, so they
are generated from one place:  python3 tools/gen_views.py

Design rules applied here:
- Headline numbers are single-value tiles; "zero is healthy" tiles turn red
  above zero and always carry a text label.
- Status is never colour alone: every coloured cell shows its status word,
  and only exceptions are coloured so that problems stand out.
- Charts are single-series bars in one colour (identity is on the axis).
- Report logic is not duplicated: panels call the shipped saved searches.
"""
import os
import xml.dom.minidom

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UI = os.path.join(ROOT, "licoryx_splunk_release_inventory", "default", "data", "ui")

# Reserved status colours (good / warning / serious / critical) and a neutral.
G, W, S, C, N = "#0AAC23", "#FBB315", "#F18A59", "#DC3C3D", "#C2C2C2"

# Tables colour only the exceptions; a healthy value stays plain so problems stand out.
CUR = {"behind": S, "ahead_unverified": W, "unknown": N}
PHASE = {"p3_only": W, "expired": C, "unknown": N}
ADV = {"matched": C, "needs_review": W, "unknown": N}
APPR = {"unapproved": S, "approval_expired": C, "no_approval_record": N, "unknown": N}
FRESH = {"stale_client": W, "stale_catalogue": S}
RUN = {"partial": W, "failed": C, "skipped": N}
REC = {"upgrade_available": S, "review": W}
SEV = {"critical": C, "high": S, "medium": W, "low": N}


def cmap(field, mapping):
    body = ",".join('"%s":%s' % kv for kv in mapping.items())
    return '<format type="color" field="%s"><colorPalette type="map">{%s}</colorPalette></format>' % (field, body)


def tile(title, query, base=None, under="", bad=False):
    opts = ['<option name="drilldown">none</option>', '<option name="numberPrecision">0</option>',
            '<option name="underLabel">%s</option>' % under]
    if bad:  # zero is healthy, anything above is not
        opts += ['<option name="useColors">1</option>', '<option name="colorMode">block</option>',
                 '<option name="rangeValues">[0]</option>', '<option name="rangeColors">["0x0AAC23","0xDC3C3D"]</option>']
    b = ' base="%s"' % base if base else ""
    return ('<panel><single><title>%s</title><search%s><query><![CDATA[%s]]></query></search>%s</single></panel>'
            % (title, b, query, "".join(opts)))


def table(title, query, base=None, fmts=(), count=20, drill=""):
    b = ' base="%s"' % base if base else ""
    return ('<panel><table><title>%s</title><search%s><query><![CDATA[%s]]></query></search>'
            '<option name="count">%d</option><option name="drilldown">%s</option><option name="wrap">true</option>'
            '<option name="rowNumbers">false</option>%s%s</table></panel>'
            % (title, b, query, count, "cell" if drill else "none", "".join(fmts), drill))


def bar(title, query, base=None, x="", y="forwarders"):
    b = ' base="%s"' % base if base else ""
    return ('<panel><chart><title>%s</title><search%s><query><![CDATA[%s]]></query></search>'
            '<option name="charting.chart">bar</option><option name="charting.legend.placement">none</option>'
            '<option name="charting.seriesColors">[0x257DE0]</option><option name="charting.axisTitleX.text">%s</option>'
            '<option name="charting.axisTitleY.text">%s</option><option name="charting.chart.showDataLabels">all</option>'
            '<option name="charting.axisY.minimumNumber">0</option><option name="charting.axisLabelsY.integerUnits">true</option><option name="charting.drilldown">none</option>'
            '<option name="height">240</option></chart></panel>' % (title, b, query, x, y))


def row(*panels):
    return "<row>" + "".join(panels) + "</row>"


def write(path, xml_text):
    dom = xml.dom.minidom.parseString(xml_text)  # also proves it is well formed
    pretty = "\n".join(line for line in dom.documentElement.toprettyxml(indent="  ").split("\n") if line.strip())
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(pretty + "\n")


def view(name, label, desc, body, fieldset=""):
    write(os.path.join(UI, "views", name + ".xml"),
          '<form version="1.1" theme="light"><label>%s</label><description>%s</description>%s%s</form>'
          % (label, desc, fieldset, body))


COMPLIANCE_BASE = '<search id="compliance"><query><![CDATA[| savedsearch "uf_release - Compliance report"]]></query></search>'
SYNTHETIC = (
    '<search base="compliance"><query><![CDATA[| stats count(eval(like(hostname, "synthetic-%"))) AS n]]></query>'
    '<done><condition match="\'result.n\' &gt; 0"><set token="synthetic">1</set></condition>'
    '<condition><unset token="synthetic"></unset></condition></done></search>'
    '<row depends="$synthetic$"><panel><html><p><b>Synthetic inventory.</b> The installed-forwarder data shown here is the '
    'built-in test fixture, not real hosts. Point the <code>uf_installed_inventory</code> macro at your verified inventory '
    'source (runbook, section 4).</p></html></panel></row>')
ADVERTISED = '| inputlookup uf_release_latest | sort 0 - advertised_sort_key | head 1 | fields advertised_version'
SOURCES = (
    '`uf_release_index` sourcetype="splunk:release:health" record_type="run" earliest=-7d '
    '| stats latest(status) AS last_status latest(error_code) AS last_error latest(http_status) AS http_status '
    'max(_time) AS last_attempt max(eval(if(in(status, "success", "unchanged"), _time, null()))) AS last_good BY collector_id source_id '
    '| eval last_error=nullif(last_error, "null"), hours_since_good=round((now()-last_good)/3600, 1) '
    '| convert timeformat="%Y-%m-%d %H:%M" ctime(last_attempt) ctime(last_good) '
    '| table source_id collector_id last_status last_error http_status last_attempt last_good hours_since_good')
PHASE_EVAL = (
    '| eval today=`uf_today`, support_phase=`uf_support_phase(today, normal_support_end, final_support_end)` '
    '| eval days_to_final_end=if(isnotnull(final_support_end), '
    'round((strptime(final_support_end, "%Y-%m-%d") - strptime(today, "%Y-%m-%d"))/86400, 0), null()) ')
LINK = ('<drilldown><condition field="advisory_id"><link target="_blank">$row.source_url|n$</link></condition>'
        '<condition></condition></drilldown>')


def overview():
    attention = (
        '| where recommendation!="none" OR advisory_status="matched" OR in(support_phase, "p3_only", "expired") '
        'OR evidence_freshness!="fresh" '
        '| table hostname installed_version os advertised_version branch_version recommendation target_reason '
        'support_phase advisory_status advisory_ids evidence_freshness')
    view("uf_overview", "Overview",
         "Universal Forwarder release position at a glance: what is advertised, how installed forwarders compare, "
         "and whether the collectors are healthy.",
         COMPLIANCE_BASE + SYNTHETIC +
         row(tile("Advertised version", ADVERTISED, under="newest UF on the download page"),
             tile("Forwarders", "| stats count", "compliance", "in inventory"),
             tile("Behind advertised", '| stats count(eval(advertised_currency="behind")) AS n', "compliance",
                  "upgrade available", bad=True),
             tile("Advisory matches", '| stats count(eval(advisory_status="matched")) AS n', "compliance",
                  "forwarders inside an affected range", bad=True),
             tile("Out of support", '| stats count(eval(support_phase="expired")) AS n', "compliance",
                  "branch past final support", bad=True),
             tile("Collector alerts", '| savedsearch "uf_release - Collector health" | stats count',
                  under="sources missing or stale", bad=True)) +
         row(bar("Forwarders by position against the advertised version",
                 '| stats count AS forwarders BY advertised_currency | sort 0 - forwarders', "compliance", "position"),
             table("Collector sources", SOURCES + ' | fields source_id last_status last_error last_good hours_since_good',
                   fmts=[cmap("last_status", RUN)], count=10)) +
         row(table("Forwarders needing attention", attention, "compliance",
                   [cmap("recommendation", REC), cmap("support_phase", PHASE), cmap("advisory_status", ADV),
                    cmap("evidence_freshness", FRESH)], 15)))


def compliance():
    def dd(token, label, field):
        return ('<input type="dropdown" token="%s" searchWhenChanged="true"><label>%s</label><choice value="*">All</choice>'
                '<default>*</default><fieldForLabel>%s</fieldForLabel><fieldForValue>%s</fieldForValue>'
                '<search base="compliance"><query><![CDATA[| fillnull value="unknown" %s | stats count BY %s | fields %s]]></query>'
                '</search></input>' % (token, label, field, field, field, field, field))

    def fixed(token, label, choices):
        return ('<input type="dropdown" token="%s" searchWhenChanged="true"><label>%s</label><choice value="*">All</choice>%s'
                '<default>*</default></input>'
                % (token, label, "".join('<choice value="%s">%s</choice>' % c for c in choices)))
    flt = ('| fillnull value="unknown" os arch package_type deployment_ring '
           '| search os=$f_os|s$ deployment_ring=$f_ring|s$ advertised_currency=$f_cur|s$ advisory_status=$f_adv|s$ '
           'hostname=$f_host|s$ ')
    fieldset = (
        '<fieldset submitButton="false" autoRun="true">' + dd("f_os", "OS", "os") +
        dd("f_ring", "Deployment ring", "deployment_ring") +
        fixed("f_cur", "Against advertised", [("current", "Current"), ("behind", "Behind"),
                                              ("ahead_unverified", "Ahead (unverified)"), ("unknown", "Unknown")]) +
        fixed("f_adv", "Advisory status", [("matched", "Matched"), ("needs_review", "Needs review"),
                                           ("none_found", "None found"), ("unknown", "Unknown")]) +
        '<input type="text" token="f_host" searchWhenChanged="true"><label>Hostname (wildcards allowed)</label>'
        '<default>*</default></input></fieldset>')
    view("uf_compliance", "Compliance",
         "Each installed forwarder against the catalogue. The currency, support, advisory, approval and freshness columns "
         "are independent; missing evidence shows as unknown, and a downgrade is never recommended.",
         COMPLIANCE_BASE + SYNTHETIC +
         row(tile("Forwarders shown", flt + "| stats count", "compliance", "matching the filters"),
             tile("Current", flt + '| stats count(eval(advertised_currency="current")) AS n', "compliance",
                  "on the advertised version"),
             tile("Behind in branch", flt + '| stats count(eval(branch_currency="behind")) AS n', "compliance",
                  "newer patch exists in the same branch", bad=True),
             tile("Unapproved", flt + '| stats count(eval(in(approval_status, "unapproved", "approval_expired"))) AS n',
                  "compliance", "version differs from the approved one", bad=True),
             tile("Stale evidence", flt + '| stats count(eval(evidence_freshness!="fresh")) AS n', "compliance",
                  "client or catalogue not fresh", bad=True)) +
         row(bar("Forwarders by installed branch", flt + '| stats count AS forwarders BY branch | sort 0 - forwarders',
                 "compliance", "branch"),
             bar("Forwarders by support phase", flt + '| stats count AS forwarders BY support_phase | sort 0 - forwarders',
                 "compliance", "support phase")) +
         row(table("Forwarders", flt +
                   '| table hostname installed_version os arch package_type deployment_ring advertised_version '
                   'branch_version advertised_currency branch_currency major_lag minor_lag recommendation target_reason '
                   'support_phase final_support_end days_to_expiry support_warning advisory_status advisory_match_count '
                   'advisory_ids advisory_review_ids approval_status approved_version evidence_freshness', "compliance",
                   [cmap("advertised_currency", CUR), cmap("branch_currency", CUR), cmap("recommendation", REC),
                    cmap("support_phase", PHASE), cmap("advisory_status", ADV), cmap("approval_status", APPR),
                    cmap("evidence_freshness", FRESH)], 25)),
         fieldset)


def releases():
    def lk(token, label, field, default):
        return ('<input type="dropdown" token="%s" searchWhenChanged="true"><label>%s</label><default>%s</default>'
                '<fieldForLabel>%s</fieldForLabel><fieldForValue>%s</fieldForValue>'
                '<search><query><![CDATA[| inputlookup uf_release_latest | stats count BY %s | fields %s]]></query></search>'
                '</input>' % (token, label, default, field, field, field, field))
    platform = 'where os=$p_os|s$ arch=$p_arch|s$ package_type=$p_type|s$ '
    view("uf_releases", "Releases and support",
         "The newest published patch in each branch for a platform, and the vendor support dates per branch. "
         "Support dates apply to the product branch only.",
         row(tile("Advertised version", ADVERTISED, under="newest UF on the download page"),
             tile("Platforms tracked", '| inputlookup uf_release_latest | stats dc(eval(os."/".arch."/".package_type)) AS n',
                  under="OS, architecture and package type"),
             tile("Packages in catalogue", '| inputlookup uf_release_catalogue | stats dc(record_id) AS n',
                  under="active and previous generation"),
             tile("Ambiguous platforms", '| inputlookup uf_release_latest | stats sum(ambiguous) AS n',
                  under="two builds of one version", bad=True),
             tile("Stale catalogue entries", '| inputlookup uf_release_latest | stats sum(catalogue_stale) AS n',
                  under="collector has not refreshed", bad=True)) +
         row(table("Newest patch per branch for $p_os$ / $p_arch$ / $p_type$",
                   '| inputlookup uf_release_latest ' + platform +
                   '| lookup uf_release_lifecycle product branch OUTPUT normal_support_end final_support_end ' + PHASE_EVAL +
                   '| eval is_advertised=if(branch_sort_key=advertised_sort_key, "yes", "no") | sort 0 - branch_sort_key '
                   '| table branch branch_version is_advertised advertised_version support_phase normal_support_end '
                   'final_support_end days_to_final_end ambiguous historical_above_advertised',
                   fmts=[cmap("support_phase", PHASE), cmap("is_advertised", {"yes": "#D6E6F8"})], count=15)) +
         row(table("Packages for the selected platform (newest first)",
                   '| inputlookup uf_release_catalogue ' + platform + '| dedup record_id | sort 0 - version_sort_key '
                   '| eval first_seen=strftime(first_seen_epoch, "%Y-%m-%d"), last_seen=strftime(last_seen_epoch, "%Y-%m-%d") '
                   '| table version branch build filename source_id first_seen last_seen', count=10),
             table("Vendor support dates by branch",
                   '| inputlookup uf_release_lifecycle ' + PHASE_EVAL +
                   '| eval k=`uf_version_sort_key(branch.".0")` | sort 0 - k '
                   '| table branch ga_date normal_support_end final_support_end support_phase days_to_final_end exceptions_raw',
                   fmts=[cmap("support_phase", PHASE)], count=10)),
         '<fieldset submitButton="false" autoRun="true">' + lk("p_os", "OS", "os", "linux") +
         lk("p_arch", "Architecture", "arch", "x86_64") + lk("p_type", "Package type", "package_type", "tgz") + '</fieldset>')


def advisories():
    view("uf_advisories", "Security advisories",
         "Advisories that explicitly apply to the Universal Forwarder, the items a person must review, and the installed "
         "forwarders that match. Click an advisory ID to open the vendor bulletin.",
         row(tile("UF advisories", '| inputlookup uf_release_advisories where rule_status="active" | stats dc(advisory_id) AS n',
                  under="with version rules"),
             tile("Version rules", '| inputlookup uf_release_advisories where rule_status="active" | stats count',
                  under="per platform and range"),
             tile("Awaiting review", '| savedsearch "uf_release - Advisory review queue" | stats count',
                  under="ambiguous items, no decision yet", bad=True),
             tile("Forwarders matched", '| savedsearch "uf_release - Advisory matches detail" | stats dc(client_guid) AS n',
                  under="installed version inside an affected range", bad=True),
             tile("Catalogue complete", '| inputlookup uf_release_active where source_id="advisories" '
                  '| eval s=if(advisory_catalogue_complete=1, "Yes", "No") | fields s',
                  under="if No, advisory status stays unknown")) +
         row(table("Forwarders matching an advisory",
                   '| savedsearch "uf_release - Advisory matches detail" | sort 0 - cvss_score',
                   fmts=[cmap("severity", SEV)], count=10, drill=LINK)) +
         row(table("Advisories affecting the Universal Forwarder",
                   '| inputlookup uf_release_advisories where rule_status="active" '
                   '| stats max(cvss_score) AS cvss_score values(severity) AS severity values(platform) AS platforms '
                   'values(branch) AS branches values(fixed_version) AS fixed_versions values(cves) AS cves '
                   'values(published_raw) AS published values(source_url) AS source_url BY advisory_id '
                   '| sort 0 - advisory_id '
                   '| table advisory_id published severity cvss_score platforms branches fixed_versions cves source_url',
                   fmts=[cmap("severity", SEV)], count=10, drill=LINK)) +
         row(table("Review queue (needs a human decision)",
                   '| savedsearch "uf_release - Advisory review queue" '
                   "| foreach branch review_detail [ eval <<FIELD>>=nullif('<<FIELD>>', \"null\") ] "
                   '| table advisory_id review_reason branch original_text review_detail source_url', count=10, drill=LINK)))


def health():
    runs = '`uf_release_index` sourcetype="splunk:release:health" record_type="run" '
    view("uf_collector_health", "Collector health",
         "Whether each collector source is reporting, what it last returned, and whether every published snapshot "
         "reconciled with its manifest.",
         row(tile("Sources reporting", runs + 'earliest=-7d | stats dc(source_id) AS n', under="of 4, last 7 days"),
             tile("Collector alerts", '| savedsearch "uf_release - Collector health" | stats count',
                  under="expected sources missing or stale", bad=True),
             tile("Unreconciled manifests", '| savedsearch "uf_release - Unreconciled manifests" | stats count',
                  under="snapshots that did not match their manifest", bad=True),
             tile("Failed runs", runs + 'status="failed" earliest=-24h | stats count', under="last 24 hours", bad=True)) +
         row(table("Sources", SOURCES, fmts=[cmap("last_status", RUN)], count=10)) +
         row(table("Active generations",
                   '| inputlookup uf_release_active | eval activated=strftime(activated_at, "%Y-%m-%d %H:%M"), '
                   'pinned=if(pinned=1, "pinned", "no") '
                   '| table source_id generation previous_generation indexed_records activated last_status pinned',
                   fmts=[cmap("last_status", RUN), cmap("pinned", {"pinned": W})], count=10)) +
         row(table("Collector alerts (empty when healthy)", '| savedsearch "uf_release - Collector health"', count=5),
             table("Unreconciled manifests (empty when healthy)", '| savedsearch "uf_release - Unreconciled manifests"',
                   count=5)) +
         row(table("Recent runs", runs + 'earliest=-7d '
                   '| eval error_code=nullif(error_code, "null"), time=strftime(_time, "%Y-%m-%d %H:%M:%S") | sort 0 - _time '
                   '| table time source_id status http_status error_code record_count elapsed_ms validation_outcome lost_state',
                   fmts=[cmap("status", RUN)], count=15)))


APP = "licoryx_splunk_release_inventory"
SCHEMES = (("splunk_current_releases", "Current releases", "the newest forwarder on the download page"),
           ("splunk_previous_releases", "Previous releases", "every older forwarder package"),
           ("splunk_product_lifecycle", "Product lifecycle", "vendor support dates per branch"),
           ("splunk_security_advisories", "Security advisories", "vendor security bulletins"))
# What to do for each error code a collector run can report (runbook, section 6).
ADVICE = (
    ("access_denied", "The vendor website refused the request (HTTP 403). Nothing is wrong with the input settings. "
                      "The last good data is kept and the next interval retries. If it never succeeds from this "
                      "network, raise it with your proxy team or Splunk Support."),
    ("proxy_access_denied", "Your proxy refused the connection. Ask the proxy team to allow www.splunk.com and "
                            "advisory.splunk.com for this heavy forwarder."),
    ("proxy_auth_required", "The proxy rejected the stored credential. Check the proxy profile and its password."),
    ("proxy_config_invalid", "The proxy profile is incomplete. Check local/release_inventory.conf."),
    ("tls_verification_failed", "The certificate could not be verified. Point ca_bundle at your inspection root "
                                "certificate. Never disable verification."),
    ("timeout", "The site did not answer in time. The next interval retries."),
    ("network_error", "The connection failed. Check DNS, routing and the proxy profile."),
    ("rate_limited", "The site asked the collector to slow down. The next interval retries."),
    ("server_error", "The site returned a server error. The next interval retries."),
    ("login_page_detected", "A sign-in or interstitial page was served instead of the data. Check the proxy."),
    ("config_invalid", "The input or release_inventory.conf settings are invalid. Open the input and correct them."),
    ("response_too_large", "Raise max_response_bytes on that input."),
)


def setup():
    m = "../../manager/%s/" % APP  # relative, so locale and root_endpoint prefixes are kept
    inputs = "".join('<li><a href="%sdata/inputs/%s" target="_blank">%s</a> &#8212; %s</li>' % (m, s, label, what)
                     for s, label, what in SCHEMES)
    rest = " | append [ ".join(
        '| rest splunk_server=local count=0 /servicesNS/-/%s/data/inputs/%s | eval scheme="%s"' % (APP, s, s)
        for s, _l, _w in SCHEMES) + " ]" * (len(SCHEMES) - 1)
    advice = "case(" + ", ".join('last_error=="%s", "%s"' % kv for kv in ADVICE) + (
        ', isnull(last_error) AND in(last_status, "success", "unchanged"), "Healthy. Nothing to do.", '
        'true(), "See the runbook, section 6 (Recovery).")')
    view("uf_setup", "Setup",
         "Where to configure the app. One package serves both tiers: the search tier needs the index, roles and "
         "scheduled searches; the one designated heavy forwarder needs the four data inputs.",
         row('<panel><title>1. Search tier</title><html><ol>'
             '<li><a href="%sdata/indexes" target="_blank">Indexes</a> &#8212; create <code>splunk_release_inventory</code>, '
             'or point the <code>uf_release_index</code> <a href="%sdata/macros" target="_blank">macro</a> at your index.</li>'
             '<li><a href="%sauthorization/roles" target="_blank">Roles</a> &#8212; create <code>uf_release_writer</code> '
             '(owns the writer searches) and <code>uf_release_approver</code>.</li>'
             '<li><a href="%sdata/lookup-table-files" target="_blank">Lookup files</a> &#8212; in '
             '<code>uf_release_expected_inputs.csv</code> set the heavy forwarder name and <code>enabled=1</code>.</li>'
             '<li><a href="%ssaved/searches" target="_blank">Scheduled searches</a> &#8212; enable the '
             '<code>uf_release - Activate / Build / Prune</code> searches on one search stack only.</li>'
             '</ol><p>Leave the data inputs disabled on the search tier.</p></html></panel>' % (m, m, m, m, m),
             '<panel><title>2. Heavy forwarder: configure inputs</title><html>'
             '<p>Open this page <b>on the designated heavy forwarder</b>; the links configure the instance you are '
             'signed in to. Each input ships disabled.</p><ul>%s</ul>'
             '<p><a href="%sdatainputstats" target="_blank">All data inputs</a></p>'
             '<p>Proxy and certificate settings are not in the input form. Put them in '
             '<code>local/release_inventory.conf</code> on the heavy forwarder (runbook, section 2). If Splunk Web is '
             'off there, enable the inputs in <code>local/inputs.conf</code> with <code>disabled = 0</code>.</p>'
             '</html></panel>' % (inputs, m)) +
         row(table("Inputs on this instance (click a row to open its configuration)",
                   rest + ' | eval state=if(disabled=1 OR disabled="true", "disabled", "enabled") '
                   '| rename title AS input | table scheme input state index interval proxy_profile',
                   fmts=[cmap("state", {"disabled": N})], count=10,
                   drill='<drilldown><link target="_blank">/manager/%s/data/inputs/$row.scheme|u$</link></drilldown>' % APP)) +
         row(table("Last run per source, and what to do",
                   '`uf_release_index` sourcetype="splunk:release:health" record_type="run" earliest=-7d '
                   '| stats latest(status) AS last_status latest(error_code) AS last_error latest(http_status) AS http_status '
                   'max(_time) AS last_attempt BY collector_id source_id '
                   '| eval last_error=nullif(last_error, "null") | eval what_to_do=' + advice + ' '
                   '| convert timeformat="%Y-%m-%d %H:%M" ctime(last_attempt) '
                   '| table source_id collector_id last_status last_error http_status last_attempt what_to_do',
                   fmts=[cmap("last_status", RUN)], count=10)))


NAV = '''<nav search_view="search">
  <view name="uf_overview" default="true" />
  <view name="uf_compliance" />
  <view name="uf_releases" />
  <view name="uf_advisories" />
  <view name="uf_collector_health" />
  <view name="uf_setup" />
  <collection label="Reports">
    <saved name="uf_release - Compliance report" />
    <saved name="uf_release - Advisory matches detail" />
    <saved name="uf_release - Advisory review queue" />
    <saved name="uf_release - Collector health" />
    <saved name="uf_release - Unreconciled manifests" />
    <saved name="uf_release - Smoke test" />
    <view name="reports" />
  </collection>
  <view name="search" />
</nav>
'''


def main():
    os.makedirs(os.path.join(UI, "views"), exist_ok=True)
    overview()
    compliance()
    releases()
    advisories()
    health()
    setup()
    xml.dom.minidom.parseString(NAV)
    with open(os.path.join(UI, "nav", "default.xml"), "w", encoding="utf-8") as fh:
        fh.write(NAV)
    print("wrote 6 views and nav")


if __name__ == "__main__":
    main()
