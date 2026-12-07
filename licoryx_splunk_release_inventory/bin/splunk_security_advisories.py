"""Modular input: splunk_security_advisories (licoryx_splunk_release_inventory)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from release_inventory import collectors, modinput  # noqa: E402

SCHEME = "splunk_security_advisories"


def _run(stanza, params, info, out, logger):
    collectors.run_stanza(SCHEME, stanza, params, info, out, logger)


if __name__ == "__main__":
    sys.exit(modinput.main(SCHEME, _run))
