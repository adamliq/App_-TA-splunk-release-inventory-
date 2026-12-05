"""Small .conf parser (stanzas, keys, backslash continuations, duplicates)."""

import re

STANZA_RE = re.compile(r"^\[(.*)\]\s*$")


class ConfError(Exception):
    pass


def parse(text, path="<conf>"):
    stanzas = {"default": {}}
    order = []
    current = "default"
    problems = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = STANZA_RE.match(stripped)
        if m:
            current = m.group(1)
            if current in stanzas and current != "default":
                problems.append("%s: duplicate stanza [%s]" % (path, current))
            stanzas.setdefault(current, {})
            order.append(current)
            continue
        if "=" not in line:
            problems.append("%s:%d: line without '='" % (path, i))
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        while value.endswith("\\") and i < len(lines):
            value = value[:-1] + "\n" + lines[i].strip()
            i += 1
        if key in stanzas[current]:
            problems.append("%s: duplicate key %s in [%s]" % (path, key, current))
        stanzas[current][key] = value
    return stanzas, problems
