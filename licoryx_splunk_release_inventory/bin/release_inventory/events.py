"""Event construction and modular-input stream output.

stdout is reserved for the modular input protocol: only ``EventWriter``
writes to it.  Events are compact JSON with an explicit sourcetype, the
configured index, and event time equal to observation time.
"""

import hashlib
import json
import sys
import time
import uuid
from xml.sax.saxutils import escape

from . import SCHEMA_VERSION

SOURCETYPE_PACKAGE = "splunk:release:package"
SOURCETYPE_LIFECYCLE = "splunk:release:lifecycle"
SOURCETYPE_ADVISORY = "splunk:release:advisory"
SOURCETYPE_HEALTH = "splunk:release:health"

# Keys never allowed in an emitted event (defence in depth).
FORBIDDEN_KEYS = frozenset([
    "session_key", "sessionKey", "password", "clear_password", "proxy_password",
    "authorization", "proxy_authorization", "raw_html", "body",
])

# Observation metadata never contributes to content hashes.
OBSERVATION_FIELDS = frozenset([
    "observed_at", "observed_at_epoch", "run_id", "collector_id", "source_id",
    "source_url", "record_id", "content_hash", "schema_version", "record_type",
])


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(record, fields):
    """SHA-256 over canonical, ordered identity fields."""
    payload = [[f, record.get(f)] for f in fields]
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def content_hash(record):
    body = dict((k, v) for k, v in record.items() if k not in OBSERVATION_FIELDS)
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def new_run_id():
    return uuid.uuid4().hex


def utc_iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


class RunContext(object):
    """Common fields shared by every event in one collector run."""

    def __init__(self, collector_id, source_id, source_url, run_id=None, observed_at=None):
        self.collector_id = collector_id
        self.source_id = source_id
        self.source_url = source_url
        self.run_id = run_id or new_run_id()
        self.observed_at_epoch = int(observed_at if observed_at is not None else time.time())
        self.started = time.time()

    @property
    def observed_at(self):
        return utc_iso(self.observed_at_epoch)

    def common(self, record_type):
        return {
            "schema_version": SCHEMA_VERSION,
            "record_type": record_type,
            "collector_id": self.collector_id,
            "source_id": self.source_id,
            "source_url": self.source_url,
            "run_id": self.run_id,
            "observed_at": self.observed_at,
        }

    def build(self, record_type, payload, record_id=None, chash=None):
        event = self.common(record_type)
        for key, value in payload.items():
            if key in FORBIDDEN_KEYS:
                raise ValueError("refusing to emit forbidden key %r" % key)
            event[key] = value
        event["record_id"] = record_id or payload.get("record_id")
        event["content_hash"] = chash or payload.get("content_hash") or content_hash(payload)
        if not event["record_id"]:
            raise ValueError("record_id required")
        return event


class EventWriter(object):
    """Writes ``<stream><event>`` XML to stdout for splunkd."""

    def __init__(self, stanza, index, out=None):
        self.stanza = stanza
        self.index = index
        self.out = out if out is not None else sys.stdout
        self._opened = False
        self.count = 0

    def _open(self):
        if not self._opened:
            self.out.write("<stream>")
            self._opened = True

    def write(self, sourcetype, event, epoch):
        self._open()
        data = canonical_json(event)
        parts = ['<event stanza="%s">' % escape(self.stanza, {'"': "&quot;"})]
        parts.append("<time>%d</time>" % int(epoch))
        if self.index:
            parts.append("<index>%s</index>" % escape(self.index))
        parts.append("<sourcetype>%s</sourcetype>" % escape(sourcetype))
        parts.append("<source>%s</source>" % escape(self.stanza))
        parts.append("<data>%s</data>" % escape(data))
        parts.append("</event>")
        self.out.write("".join(parts))
        self.count += 1

    def flush(self):
        self.out.flush()

    def close(self):
        if self._opened:
            self.out.write("</stream>")
        self.out.flush()


class BufferedWriter(object):
    """Collects events first so a snapshot is only published once validated."""

    def __init__(self):
        self.events = []

    def write(self, sourcetype, event, epoch):
        self.events.append((sourcetype, event, epoch))

    def drain_to(self, writer):
        for sourcetype, event, epoch in self.events:
            writer.write(sourcetype, event, epoch)
        self.events = []
