"""Reference compliance evaluation.

The search tier implements the same rules in SPL (``uf_release_compliance``
saved search and macros).  This module is the tested specification of that
behaviour and is not called by the modular inputs.

Every output field is independent; missing evidence yields ``unknown``.
Versions above the catalogue are ``ahead_unverified``; downgrades are never
recommended.  Architecture is never assumed.
"""

from . import lifecycle, versions
from .advisories import rule_matches

UNKNOWN = "unknown"


def _cmp_status(installed, target):
    if not installed or not target:
        return UNKNOWN
    try:
        c = versions.compare(installed, target)
    except versions.VersionError:
        return UNKNOWN
    return "current" if c == 0 else ("behind" if c < 0 else "ahead_unverified")


def _agreed(rows, field):
    values = set(r.get(field) for r in rows)
    return values.pop() if len(values) == 1 else None


def resolve_target(latest_rows, product, os_name, arch, package_type, branch):
    """Return (advertised_version, branch_version, reason).

    ``latest_rows`` are dicts shaped like ``uf_release_latest`` rows.
    Advertised currency is judged per platform (any branch), branch currency
    per platform and branch.  When the package format is unknown, a value is
    used only if every eligible format agrees.
    """
    if not os_name or not arch:
        return None, None, "unknown_platform"
    rows = [r for r in latest_rows if r["product"] == product and r["os"] == os_name and r["arch"] == arch]
    if package_type:
        rows = [r for r in rows if r["package_type"] == package_type]
    if not rows:
        return None, None, "no_catalogue_entry"
    advertised = _agreed(rows, "advertised_version")
    branch_rows = [r for r in rows if r["branch"] == branch]
    branch_version = _agreed(branch_rows, "branch_version") if branch_rows else None
    reason = None
    if advertised is None:
        reason = "package_formats_disagree"
    elif not branch_rows:
        reason = "branch_not_in_catalogue"
    elif branch_version is None:
        reason = "package_formats_disagree"
    return advertised, branch_version, reason


def evaluate(client, latest_rows, lifecycle_by_branch, rules, approvals, today,
             catalogue_stale=False, advisory_catalogue_complete=True, client_stale=False,
             warning_days=(90, 60, 30), dismissed_review_ids=frozenset()):
    installed = client.get("installed_version")
    out = {"client_guid": client.get("client_guid"), "installed_version": installed}
    valid = versions.is_version(installed or "")
    branch = versions.branch_of(installed) if valid else None
    out["branch"] = branch

    adv = brv = None
    reason = "invalid_installed_version"
    if valid:
        adv, brv, reason = resolve_target(latest_rows, client.get("product") or "splunkforwarder",
                                          client.get("os"), client.get("arch"), client.get("package_type"), branch)
    out["target_reason"] = reason
    out["advertised_version"] = adv
    out["branch_version"] = brv
    out["advertised_currency"] = _cmp_status(installed, adv) if valid else UNKNOWN
    out["branch_currency"] = _cmp_status(installed, brv) if valid else UNKNOWN
    out["major_lag"] = out["minor_lag"] = None
    if valid and adv:
        a, i = versions.parse_version(adv), versions.parse_version(installed)
        out["major_lag"] = max(0, a[0] - i[0])
        out["minor_lag"] = max(0, a[1] - i[1]) if a[0] == i[0] else None
    out["recommendation"] = "upgrade_available" if "behind" in (out["advertised_currency"], out["branch_currency"]) \
        else ("review" if out["advertised_currency"] in (UNKNOWN, "ahead_unverified") else "none")

    lc = lifecycle_by_branch.get(branch) if branch else None
    phase, days = lifecycle.support_phase(lc, today)
    out["support_phase"] = phase
    out["days_to_expiry"] = days
    out["support_warning"] = lifecycle.support_warning(days, warning_days)
    out["support_scope"] = "product_branch_only" if lc else None

    matches = []
    unknown_match = False
    if valid:
        for rule in rules:
            m = rule_matches(rule, installed, client.get("os"))
            if m is True:
                matches.append(rule["advisory_id"])
            elif m is None and rule.get("rule_status") == "active":
                unknown_match = True
    # A review closed as not_applicable (per revision record_id) no longer blocks.
    pending = [r for r in rules if r.get("rule_status") == "needs_review"
               and r.get("record_id") not in dismissed_review_ids
               and (r.get("branch") is None or r.get("branch") == branch)]
    out["advisory_review_ids"] = sorted(set(r["advisory_id"] for r in pending))
    out["advisory_ids"] = sorted(set(matches))
    out["advisory_match_count"] = len(out["advisory_ids"])
    if matches:
        out["advisory_status"] = "matched"
    elif pending:
        out["advisory_status"] = "needs_review"
    elif not valid or unknown_match or not advisory_catalogue_complete:
        out["advisory_status"] = UNKNOWN  # no matches in incomplete data means unknown
    else:
        out["advisory_status"] = "none_found"

    out["approval_status"] = _approval(client, approvals, today)
    out["evidence_freshness"] = "stale_catalogue" if catalogue_stale else ("stale_client" if client_stale else "fresh")
    if catalogue_stale:
        out["catalogue_stale"] = True
    return out


def _approval(client, approvals, today):
    key = (client.get("os"), client.get("arch"), client.get("package_type") or "*", client.get("deployment_ring"))
    candidates = [a for a in approvals
                  if (a["os"], a["arch"], a.get("package_type") or "*", a["deployment_ring"]) == key]
    if not candidates:
        return "no_approval_record"
    a = candidates[0]
    if a.get("expiry") and today.isoformat() > a["expiry"]:
        return "approval_expired"
    try:
        same = versions.compare(a["approved_version"], client.get("installed_version") or "") == 0
    except versions.VersionError:
        return UNKNOWN
    return "approved" if same else "unapproved"
