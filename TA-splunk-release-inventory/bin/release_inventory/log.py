"""Logging to splunkd's log directory, never to stdout, with redaction."""

import logging
import logging.handlers
import os
import re
import sys

LOG_FILE = "ta_splunk_release_inventory.log"

_REDACTIONS = (
    (re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1***:***@"),
    (re.compile(r"(?i)(session_?key|password|authorization|proxy-authorization)(\"?\s*[:=]\s*\"?)[^\s\",]+"),
     r"\1\2***"),
    (re.compile(r"<session_key>[^<]*</session_key>"), "<session_key>***</session_key>"),
)


def redact(text):
    for rx, repl in _REDACTIONS:
        text = rx.sub(repl, text)
    return text


class RedactingFormatter(logging.Formatter):
    def format(self, record):
        return redact(logging.Formatter.format(self, record))


def get_logger(name, level=logging.INFO):
    logger = logging.getLogger("ta_release_inventory." + name)
    if logger.handlers:
        return logger
    logger.setLevel(level)
    logger.propagate = False
    fmt = RedactingFormatter("%(asctime)s %(levelname)s pid=%(process)d logger=%(name)s %(message)s")
    handler = None
    home = os.environ.get("SPLUNK_HOME")
    if home:
        log_dir = os.path.join(home, "var", "log", "splunk")
        try:
            handler = logging.handlers.RotatingFileHandler(
                os.path.join(log_dir, LOG_FILE), maxBytes=10 * 1024 * 1024, backupCount=5)
        except (IOError, OSError):
            handler = None
    if handler is None:
        handler = logging.StreamHandler(sys.stderr)  # splunkd captures stderr
    handler.setFormatter(fmt)
    logger.addHandler(handler)
    return logger
