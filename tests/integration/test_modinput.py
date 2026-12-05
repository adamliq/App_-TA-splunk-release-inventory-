import io
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

from conftest import TA_BIN, FakeClient, fixture_text, parse_stream

from release_inventory import collectors, modinput

SCHEMES = ("splunk_current_releases", "splunk_previous_releases", "splunk_product_lifecycle",
           "splunk_security_advisories")


def test_scheme_discovery_via_real_scripts():
    for scheme in SCHEMES:
        out = subprocess.run([sys.executable, os.path.join(TA_BIN, scheme + ".py"), "--scheme"],
                             capture_output=True, text=True, check=True, env={"PATH": os.environ["PATH"]})
        root = ET.fromstring(out.stdout)
        assert root.findtext("streaming_mode") == "xml"
        assert root.findtext("use_external_validation") == "true"
        names = [a.get("name") for a in root.iter("arg")]
        assert {"timeout_seconds", "max_retries", "proxy_profile"} <= set(names)
        assert out.stderr == ""


def _validation_xml(params):
    body = "".join('<param name="%s">%s</param>' % kv for kv in params.items())
    return ('<items><server_host>hf01</server_host><server_uri>https://127.0.0.1:8089</server_uri>'
            '<session_key>SECRET</session_key><checkpoint_dir>/tmp</checkpoint_dir>'
            '<item name="uf_current">%s</item></items>' % body)


def test_argument_validation():
    out = io.StringIO()
    rc = modinput.main("splunk_current_releases", None, ["--validate-arguments"],
                       io.StringIO(_validation_xml({"timeout_seconds": "30", "proxy_profile": "direct"})), out)
    assert rc == 0 and out.getvalue() == ""
    for bad in ({"timeout_seconds": "0"}, {"max_retries": "x"}, {"proxy_profile": "unknown_profile"},
                {"additional_redirect_hosts": "evil.example"}, {"required_os_families": "beos"}):
        out = io.StringIO()
        rc = modinput.main("splunk_current_releases", None, ["--validate-arguments"],
                           io.StringIO(_validation_xml(bad)), out)
        assert rc == 1 and out.getvalue().startswith("<error><message>")


def test_validation_rejects_dtd():
    out = io.StringIO()
    rc = modinput.main("splunk_current_releases", None, ["--validate-arguments"],
                       io.StringIO('<!DOCTYPE x [<!ENTITY a "b">]><items/>'), out)
    assert rc == 1


def test_streaming_run_and_no_secret_leak(tmp_path, capsys):
    cfg = ('<input><server_host>hf01</server_host><server_uri>https://127.0.0.1:8089</server_uri>'
           '<session_key>SECRET-SESSION-KEY</session_key><checkpoint_dir>%s</checkpoint_dir><configuration>'
           '<stanza name="splunk_current_releases://uf_current"><param name="index">splunk_release_inventory</param>'
           '<param name="interval">21600</param></stanza></configuration></input>' % tmp_path)
    client = FakeClient({collectors.SOURCES["splunk_current_releases"][1]:
                         fixture_text("packages", "current.html").encode()})

    def run_stanza(stanza, params, info, out, logger):
        collectors.run_stanza("splunk_current_releases", stanza, params, info, out, logger,
                              client_factory=lambda p: client)
    out = io.StringIO()
    rc = modinput.main("splunk_current_releases", run_stanza, [], io.StringIO(cfg), out)
    assert rc == 0
    text = out.getvalue()
    assert text.startswith("<stream>") and text.endswith("</stream>")
    events = parse_stream(text)
    assert events[-1][1]["record_type"] == "run" and events[-1][1]["collector_id"] == "hf01"
    assert "SECRET-SESSION-KEY" not in text
    captured = capsys.readouterr()
    assert "SECRET-SESSION-KEY" not in captured.out + captured.err


def test_log_redaction():
    from release_inventory.log import redact
    assert "pw" not in redact("proxy http://user:pw@proxy:8080 failed")
    assert "abc" not in redact("session_key=abc next")
    assert "abc" not in redact("<session_key>abc</session_key>")


def test_previous_releases_size_default():
    from release_inventory import config
    assert config.validate_params("splunk_previous_releases", {})["max_response_bytes"] == 33554432
    assert config.validate_params("splunk_current_releases", {})["max_response_bytes"] == 8388608
