"""Numeric version handling.

Vendor version strings are preserved verbatim.  Comparison uses integer
tuples padded to four components, so ``10.6.2`` and ``10.6.2.0`` sort equal
while remaining distinct strings.  Versions are never compared lexically and
build hashes are never used as chronology.
"""

import re

VERSION_RE = re.compile(r"^[0-9]+(?:[.][0-9]+){2,3}$")
# Branches may be written as "9.2" or "9.2.x" in vendor tables.
BRANCH_RE = re.compile(r"^([0-9]+)[.]([0-9]+)(?:[.][xX*])?$")
SORT_COMPONENTS = 4
MAX_COMPONENT = 99999  # keeps the fixed-width sort key at 5 digits


class VersionError(ValueError):
    pass


def is_version(text):
    return bool(text) and bool(VERSION_RE.match(text))


def parse_version(text):
    """Return the integer components of a 3 or 4 part version string."""
    if not isinstance(text, str) or not VERSION_RE.match(text):
        raise VersionError("not a 3 or 4 part numeric version: %r" % (text,))
    parts = [int(p) for p in text.split(".")]
    if any(p > MAX_COMPONENT for p in parts):
        raise VersionError("version component out of range: %r" % (text,))
    return parts


def sort_tuple(text):
    """Integer tuple padded with zeros to four components."""
    parts = parse_version(text)
    return tuple(parts + [0] * (SORT_COMPONENTS - len(parts)))


def sort_key(text):
    """Fixed-width string key whose lexical order equals numeric order.

    Emitted in events so that SPL can compare versions safely with plain
    string comparison (see the ``uf_version_sort_key`` macro, which builds the
    identical key at search time).
    """
    return ".".join("%05d" % p for p in sort_tuple(text))


def branch_of(text):
    parts = parse_version(text)
    return "%d.%d" % (parts[0], parts[1])


def normalise_branch(text):
    """Return ``major.minor`` for a branch label or version, else ``None``."""
    if not text:
        return None
    text = text.strip()
    m = BRANCH_RE.match(text)
    if m:
        return "%d.%d" % (int(m.group(1)), int(m.group(2)))
    if is_version(text):
        return branch_of(text)
    return None


def compare(a, b):
    """-1, 0 or 1 comparing two version strings numerically."""
    ta, tb = sort_tuple(a), sort_tuple(b)
    return (ta > tb) - (ta < tb)
