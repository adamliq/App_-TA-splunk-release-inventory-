"""Collection runs for the four modular inputs.

Every run: lock stanza -> load checkpoint -> fetch (bounded) -> parse ->
validate -> publish (snapshot, then manifest) -> save checkpoint -> health.
Nothing is published for a run that fails validation, and the last good
checkpoint is kept, so failed runs can never clear good records.
"""

import time

from . import advisories, config, events, lifecycle, packages
from .events import (SOURCETYPE_ADVISORY, SOURCETYPE_HEALTH, SOURCETYPE_LIFECYCLE, SOURCETYPE_PACKAGE,
                     BufferedWriter, RunContext, record_hash)
from .http_client import DEFAULT_APPROVED_HOSTS, FEED_TYPES, HTML_TYPES, FetchError, HttpClient
from .state import CheckpointStore, LockBusy, StanzaLock

SOURCES = {
    "splunk_current_releases": ("current", "https://www.splunk.com/en_us/download/universal-forwarder.html"),
    "splunk_previous_releases": ("previous",
                                 "https://www.splunk.com/en_us/download/previous-releases-universal-forwarder.html"),
    "splunk_product_lifecycle": ("lifecycle", "https://www.splunk.com/en_us/legal/splunk-software-support-policy.html"),
    "splunk_security_advisories": ("advisories", "https://advisory.splunk.com/feed.xml"),
}
# Archive listing used to bootstrap advisory history.  Structure must be
# confirmed from the HF before declaring the input operational.
ADVISORY_ARCHIVE_URL = "https://advisory.splunk.com/advisories"
DISAPPEARANCE_THRESHOLD = 2
# Packages gone for this many complete snapshots leave the checkpoint (they
# were reported as disappeared long before), so the file cannot grow forever.
FORGET_AFTER_MISSING_SNAPSHOTS = 60


class ValidationFailed(Exception):
    def __init__(self, code, detail=None):
        Exception.__init__(self, code)
        self.code = code
        self.detail = detail or {}


def run_stanza(scheme, stanza, raw_params, info, out, logger, client_factory=None, now=None,
               credential_lookup=None, conf_base=None):
    """Run one input stanza end to end.  Always attempts a health event."""
    source_id, url = SOURCES[scheme]
    params = None
    collector_id = (raw_params.get("collector_id") or info.get("server_host") or "unknown").strip()
    ctx = RunContext(collector_id, source_id, url, observed_at=now)
    writer = events.EventWriter(stanza, raw_params.get("index"), out)
    health = {"status": "failed", "error_code": None, "interval_seconds": _safe_int(raw_params.get("interval"))}
    lock = None
    locked = False
    try:
        if not info.get("checkpoint_dir"):
            raise config.ConfigError("checkpoint_dir missing from input configuration")
        lock = StanzaLock(info["checkpoint_dir"], stanza)
        params = config.validate_params(scheme, raw_params, profile_names=None)
        if params["collector_id"]:
            ctx.collector_id = params["collector_id"]
        checkpoint_dir = info["checkpoint_dir"]
        lock.__enter__()
        locked = True
        store = CheckpointStore(checkpoint_dir, stanza)
        state = store.load()
        if client_factory is not None:
            client = client_factory(params)
        else:
            lookup = credential_lookup or config.splunk_credential_lookup(info.get("session_key"))
            profile = config.resolve_profile(params["proxy_profile"], lookup, conf_base)
            client = HttpClient(
                profile=profile, timeout=params["timeout_seconds"], max_retries=params["max_retries"],
                max_bytes=params["max_response_bytes"], max_duration=params["max_run_seconds"],
                approved_hosts=tuple(DEFAULT_APPROVED_HOSTS) + tuple(params["additional_redirect_hosts"]))
        runner = RUNNERS[scheme]
        health.update(runner(ctx, params, state, store, client, writer, logger))
        if health.get("lost_state"):
            logger.warning("event=checkpoint_lost stanza=%s action=unconditional_fetch", stanza)
    except LockBusy:
        health.update(status="skipped", error_code="stanza_locked")
    except config.ConfigError:
        health.update(error_code="config_invalid")
    except FetchError as exc:
        health.update(error_code=exc.code, http_status=exc.status)
    except ValidationFailed as exc:
        health.update(error_code=exc.code, validation_outcome="rejected", validation_detail=exc.detail)
    except (lifecycle.LifecycleError, advisories.AdvisoryError) as exc:
        health.update(error_code=exc.code, validation_outcome="rejected")
    except Exception as exc:
        logger.exception("event=unexpected_error stanza=%s", stanza)
        health.update(error_code="internal_error")
    try:
        if health["status"] == "failed" and locked:
            _record_failure(info, stanza, health, logger)
    finally:
        if locked:
            lock.__exit__(None, None, None)
    health["elapsed_ms"] = int((time.time() - ctx.started) * 1000)
    emit_health(ctx, writer, health)
    writer.close()
    logger.info("event=run_complete stanza=%s source_id=%s run_id=%s status=%s error_code=%s records=%s",
                stanza, source_id, ctx.run_id, health["status"], health.get("error_code"),
                health.get("record_count"))
    return health


def _safe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _record_failure(info, stanza, health, logger):
    """Keep last good state; just stamp the failed check time."""
    try:
        store = CheckpointStore(info["checkpoint_dir"], stanza)
        state = store.load()
        if store.lost:
            return
        state["last_check"] = int(time.time())
        state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
        health["consecutive_failures"] = state["consecutive_failures"]
        for key in ("last_successful_validation", "last_content_change", "last_validated_run_id"):
            if state.get(key) is not None:
                health[key] = state[key]
        store.save(state)
    except Exception:
        logger.warning("event=failure_state_not_saved stanza=%s", stanza)


def emit_health(ctx, writer, health):
    payload = dict(health)
    payload["lost_state"] = bool(payload.get("lost_state"))
    for key in ("last_check", "last_successful_validation", "last_content_change"):
        if isinstance(payload.get(key), int):
            payload[key] = events.utc_iso(payload[key])
    event = ctx.build("run", payload,
                      record_id=record_hash({"run_id": ctx.run_id, "t": "run"}, ("run_id", "t")))
    writer.write(SOURCETYPE_HEALTH, event, ctx.observed_at_epoch)


def _emit_manifest(ctx, writer, expected, extra=None):
    payload = {"status": "success", "expected_record_count": expected}
    payload.update(extra or {})
    event = ctx.build("manifest", payload,
                      record_id=record_hash({"run_id": ctx.run_id, "t": "manifest"}, ("run_id", "t")))
    writer.write(SOURCETYPE_HEALTH, event, ctx.observed_at_epoch)


def _conditional_headers(state, store, params, now):
    """Use validators only with a prior validated snapshot and fresh state."""
    if store.lost or not state.get("last_validated_run_id"):
        return None, None
    last_full = state.get("last_full_fetch") or 0
    if now - last_full >= params["full_refresh_hours"] * 3600:
        return None, None
    return state.get("etag"), state.get("last_modified")


def _fetch_with_state(client, url, accept, state, store, params, now):
    etag, lm = _conditional_headers(state, store, params, now)
    result = client.fetch(url, accept_types=accept, etag=etag, last_modified=lm)
    if result.not_modified and not state.get("last_validated_run_id"):
        # 304 without a validated snapshot is meaningless; fetch unconditionally.
        result = client.fetch(url, accept_types=accept)
    if result.not_modified and not (etag or lm):
        raise FetchError("unexpected_not_modified", status=304)
    return result


def _unchanged(state, store, now):
    state["last_check"] = now
    state["last_successful_check"] = now
    state["consecutive_failures"] = 0
    store.save(state)
    return {
        "status": "unchanged",
        "http_status": 304,
        "validation_outcome": "not_modified",
        "validated_run_id": state.get("last_validated_run_id"),
        "last_check": now,
        "last_successful_validation": state.get("last_successful_validation"),
        "last_content_change": state.get("last_content_change"),
        "record_count": 0,
    }


def _finish_success(state, store, result, now, snapshot_hash, run_id, record_count):
    changed = snapshot_hash != state.get("snapshot_hash")
    state.update({
        "etag": result.etag,
        "last_modified": result.last_modified,
        "last_check": now,
        "last_successful_check": now,
        "last_successful_validation": now,
        "last_full_fetch": now,
        "last_validated_run_id": run_id,
        "snapshot_hash": snapshot_hash,
        "consecutive_failures": 0,
        "last_record_count": record_count,
    })
    if changed or not state.get("last_content_change"):
        state["last_content_change"] = now
    store.save(state)
    return changed


# --------------------------------------------------------------------------
# Packages
# --------------------------------------------------------------------------

def collect_packages(ctx, params, state, store, client, writer, logger):
    now = ctx.observed_at_epoch
    lost = store.lost
    result = _fetch_with_state(client, ctx.source_url, HTML_TYPES, state, store, params, now)
    if result.not_modified:
        out = _unchanged(state, store, now)
        out["lost_state"] = lost
        return out
    parsed = packages.parse_download_page(result.text())
    counts = parsed.counts()
    pkgs = parsed.packages
    if len(pkgs) < params["min_expected_packages"]:
        raise ValidationFailed("incomplete_snapshot", dict(counts, min_expected=params["min_expected_packages"]))
    present = set(p["os"] for p in pkgs)
    missing = [f for f in params["required_os_families"] if f not in present]
    if missing:
        raise ValidationFailed("required_os_missing", {"missing": missing})

    # Disappearance after two complete successful snapshots.
    known = state.get("known", {})
    current_ids = set(p["record_id"] for p in pkgs)
    disappeared = []
    for rid, meta in known.items():
        if rid in current_ids:
            continue
        meta["missing_snapshots"] = int(meta.get("missing_snapshots", 0)) + 1
        if meta["missing_snapshots"] == DISAPPEARANCE_THRESHOLD:
            disappeared.append((rid, meta))
    for p in pkgs:
        entry = known.setdefault(p["record_id"], {"first_seen": now, "version": p["version"],
                                                  "filename": p["filename"]})
        entry["missing_snapshots"] = 0
        entry["last_seen"] = now

    buf = BufferedWriter()
    for p in pkgs:
        payload = dict(p)
        payload["source_membership"] = ctx.source_id
        payload["first_seen_by_collector"] = events.utc_iso(known[p["record_id"]]["first_seen"])
        buf.write(SOURCETYPE_PACKAGE, ctx.build("package", payload), now)
    for rid, meta in disappeared:
        payload = {"package_record_id": rid, "version": meta.get("version"), "filename": meta.get("filename"),
                   "missing_snapshots": meta["missing_snapshots"], "availability": "disappeared"}
        buf.write(SOURCETYPE_PACKAGE, ctx.build("package_disappearance", payload,
                                                 record_id=record_hash({"r": rid, "s": ctx.source_id},
                                                                       ("r", "s"))), now)
    for q in parsed.quarantined:
        logger.warning("event=package_quarantined source_id=%s reason=%s url=%s", ctx.source_id, q["reason"], q["url"])
    buf.drain_to(writer)
    _emit_manifest(ctx, writer, len(pkgs), {
        "record_type_counted": "package",
        "disappearance_count": len(disappeared),
        "quarantine_count": len(parsed.quarantined),
        "quarantine_reasons": counts["quarantine_reasons"],
    })
    writer.flush()
    snapshot_hash = record_hash({"ids": sorted(current_ids)}, ("ids",))
    # Bounded history: recently missing packages stay, long-gone ones are dropped.
    state["known"] = dict((rid, meta) for rid, meta in known.items()
                          if int(meta.get("missing_snapshots", 0)) < FORGET_AFTER_MISSING_SNAPSHOTS)
    changed = _finish_success(state, store, result, now, snapshot_hash, ctx.run_id, len(pkgs))
    return {
        "status": "success",
        "http_status": result.status,
        "validation_outcome": "accepted",
        "validated_run_id": ctx.run_id,
        "record_count": len(pkgs),
        "quarantine_count": len(parsed.quarantined),
        "duplicate_count": counts["duplicates"],
        "disappearance_count": len(disappeared),
        "content_changed": changed,
        "lost_state": lost,
        "last_check": now,
        "last_successful_validation": now,
        "last_content_change": state["last_content_change"],
    }


# --------------------------------------------------------------------------
# Lifecycle
# --------------------------------------------------------------------------

def collect_lifecycle(ctx, params, state, store, client, writer, logger):
    now = ctx.observed_at_epoch
    lost = store.lost
    result = _fetch_with_state(client, ctx.source_url, HTML_TYPES, state, store, params, now)
    if result.not_modified:
        out = _unchanged(state, store, now)
        out["lost_state"] = lost
        return out
    records, evidence = lifecycle.parse_policy(result.text(), params["calendar_timezone"])
    if len(records) < params["min_expected_rows"]:
        raise ValidationFailed("incomplete_snapshot", {"rows": len(records)})
    buf = BufferedWriter()
    for rec in records:
        buf.write(SOURCETYPE_LIFECYCLE, ctx.build("lifecycle", rec), now)
    buf.drain_to(writer)
    _emit_manifest(ctx, writer, len(records), {"record_type_counted": "lifecycle",
                                               "uf_tables": evidence["uf_tables"],
                                               "rows_skipped": evidence["rows_skipped"]})
    writer.flush()
    snapshot_hash = record_hash({"h": sorted(events.content_hash(r) for r in records)}, ("h",))
    changed = _finish_success(state, store, result, now, snapshot_hash, ctx.run_id, len(records))
    return {
        "status": "success", "http_status": result.status, "validation_outcome": "accepted",
        "validated_run_id": ctx.run_id, "record_count": len(records), "content_changed": changed,
        "lost_state": lost, "last_check": now, "last_successful_validation": now,
        "last_content_change": state["last_content_change"],
    }


# --------------------------------------------------------------------------
# Advisories
# --------------------------------------------------------------------------

def collect_advisories(ctx, params, state, store, client, writer, logger):
    now = ctx.observed_at_epoch
    lost = store.lost
    deadline = time.time() + params["max_run_seconds"]
    bulletins = state.setdefault("bulletins", {})
    backfill = state.setdefault("backfill", {"started": False, "complete": False, "next_page": None,
                                             "queue": []})

    # 1. Discovery via RSS (failure here fails the run; last good is retained).
    etag, lm = _conditional_headers(state, store, params, now)
    feed = client.fetch(ctx.source_url, accept_types=FEED_TYPES, etag=etag, last_modified=lm)
    feed_items = []
    if not feed.not_modified:
        feed_items = advisories.parse_feed(feed.body)
        if len(feed_items) < params["min_feed_items"]:
            raise ValidationFailed("incomplete_feed", {"items": len(feed_items)})
    priority = []
    feed_published = {}
    for item in feed_items:
        known = bulletins.get(item["advisory_id"])
        feed_published[item["advisory_id"]] = item["published_raw"]
        if (known is None or not known.get("revision_hash")
                or known.get("feed_published_raw") != item["published_raw"]):
            priority.append(item["url"])
        bulletins.setdefault(item["advisory_id"], {"url": item["url"]})
    # Bulletins discovered earlier but never fetched successfully (a failure,
    # or cut off by max_bulletins_per_run) must be retried even when the feed
    # answers 304; otherwise they would be lost until the next full refresh.
    pending = sorted(b["url"] for b in bulletins.values() if b.get("url") and not b.get("revision_hash"))

    # 2. Archive bootstrap, bounded per run.
    pages = 0
    archive_errors = 0
    while not backfill["complete"] and pages < params["max_archive_pages_per_run"] and time.time() < deadline:
        page_url = backfill.get("next_page") or (None if backfill["started"] else ADVISORY_ARCHIVE_URL)
        if page_url is None:
            backfill["complete"] = True
            break
        try:
            page = client.fetch(page_url, accept_types=HTML_TYPES)
        except FetchError as exc:
            logger.warning("event=archive_page_failed code=%s", exc.code)
            archive_errors += 1
            break
        urls, next_url = advisories.parse_archive_page(page.text(), page_url)
        backfill["started"] = True
        queued = set(backfill["queue"])
        for u in urls:
            aid = u.rsplit("/", 1)[-1]
            if aid not in bulletins and u not in queued:
                backfill["queue"].append(u)
                queued.add(u)
        backfill["next_page"] = next_url
        pages += 1
        if not next_url:
            backfill["started"] = True
            backfill["next_page"] = None
            backfill["listing_complete"] = True
            break

    # 3. Work queue: feed changes, then backfill, then revisits (oldest first).
    revisit_before = now - params["revisit_days"] * 86400
    revisits = sorted(
        (b.get("last_fetched", 0), b["url"]) for b in bulletins.values()
        if b.get("url") and b.get("last_fetched") and b["last_fetched"] < revisit_before)
    queue = []
    seen = set()
    for u in priority + pending + list(backfill["queue"]) + [u for _t, u in revisits]:
        if u not in seen:
            seen.add(u)
            queue.append(u)
    queue = queue[: params["max_bulletins_per_run"]]

    fetched = changed = failed = rules_emitted = reviews_emitted = 0
    for url in queue:
        if time.time() >= deadline:
            break
        aid = url.rsplit("/", 1)[-1]
        try:
            page = client.fetch(url, accept_types=HTML_TYPES)
            header, rules, reviews = advisories.parse_bulletin(page.text(), url)
        except (FetchError, advisories.AdvisoryError) as exc:
            failed += 1
            logger.warning("event=bulletin_failed advisory_id=%s code=%s", aid, getattr(exc, "code", "error"))
            continue
        except Exception as exc:  # one unparseable bulletin must not abort the run
            failed += 1
            logger.warning("event=bulletin_failed advisory_id=%s code=parse_error type=%s", aid, type(exc).__name__)
            continue
        fetched += 1
        entry = bulletins.setdefault(aid, {"url": url})
        entry["last_fetched"] = now
        if aid in feed_published:
            entry["feed_published_raw"] = feed_published[aid]
        if url in backfill["queue"]:
            backfill["queue"].remove(url)
        if entry.get("revision_hash") == header["revision_hash"]:
            continue
        # Publish the complete revision: header + every rule + every review.
        buf = BufferedWriter()
        bulletin_payload = dict(header)
        bulletin_payload["supersedes_revision_id"] = entry.get("revision_id")
        buf.write(SOURCETYPE_ADVISORY, ctx.build(
            "bulletin", bulletin_payload,
            record_id=record_hash(header, ("advisory_id", "revision_id"))), now)
        for rule in rules:
            buf.write(SOURCETYPE_ADVISORY, ctx.build("advisory_rule", rule), now)
        for review in reviews:
            buf.write(SOURCETYPE_ADVISORY, ctx.build("advisory_review", review), now)
        buf.drain_to(writer)
        writer.flush()
        entry["revision_hash"] = header["revision_hash"]
        entry["revision_id"] = header["revision_id"]
        entry["last_changed"] = now
        changed += 1
        rules_emitted += len(rules)
        reviews_emitted += len(reviews)

    if backfill.get("listing_complete") and not backfill["queue"]:
        backfill["complete"] = True
    known_ids = sorted(k for k, v in bulletins.items() if v.get("revision_hash"))
    unfetched = sum(1 for v in bulletins.values() if not v.get("revision_hash"))
    status = "success" if failed == 0 and archive_errors == 0 else "partial"
    state["consecutive_failures"] = 0
    state["last_check"] = now
    state["last_successful_check"] = now
    if feed.not_modified is False:
        state["etag"], state["last_modified"] = feed.etag, feed.last_modified
        state["last_full_fetch"] = now
    state["last_validated_run_id"] = ctx.run_id
    state["last_successful_validation"] = now
    if changed:
        state["last_content_change"] = now
    if status == "success":
        state["last_successful_sync"] = now
    store.save(state)

    summary = {
        "status": status,
        "feed_http_status": feed.status,
        "feed_items": len(feed_items),
        "bulletins_fetched": fetched,
        "bulletins_changed": changed,
        "bulletins_failed": failed,
        "rules_emitted": rules_emitted,
        "reviews_emitted": reviews_emitted,
        "known_bulletins": len(known_ids),
        "coverage_start_advisory_id": known_ids[0] if known_ids else None,
        "backfill_complete": bool(backfill["complete"]),
        "backfill_pending": len(backfill["queue"]),
        "bulletins_pending": unfetched,
        "archive_pages_fetched": pages,
        "last_successful_sync": events.utc_iso(state["last_successful_sync"]) if state.get("last_successful_sync") else None,
        # Zero changed bulletins never means an empty catalogue.
        # Complete only when every discovered bulletin has been fetched and parsed.
        "catalogue_complete": bool(backfill["complete"]) and failed == 0 and unfetched == 0,
    }
    writer.write(SOURCETYPE_ADVISORY, ctx.build(
        "sync_summary", summary, record_id=record_hash({"run_id": ctx.run_id, "t": "sync"}, ("run_id", "t"))), now)
    writer.flush()
    return {
        "status": status, "http_status": feed.status,
        "validation_outcome": "accepted" if status == "success" else "partial",
        "validated_run_id": ctx.run_id, "record_count": rules_emitted + reviews_emitted,
        "bulletins_changed": changed, "bulletins_failed": failed,
        "backfill_complete": bool(backfill["complete"]), "lost_state": lost,
        "last_check": now, "last_successful_validation": now,
        "last_content_change": state.get("last_content_change"),
    }


RUNNERS = {
    "splunk_current_releases": collect_packages,
    "splunk_previous_releases": collect_packages,
    "splunk_product_lifecycle": collect_lifecycle,
    "splunk_security_advisories": collect_advisories,
}
