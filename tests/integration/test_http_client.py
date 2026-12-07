"""Real TLS + proxy tests against local servers (no internet needed)."""

import base64
import http.server
import os
import select
import socket
import socketserver
import ssl
import subprocess
import threading

import pytest

from release_inventory import config
from release_inventory.http_client import FetchError, HttpClient, ProxyProfile, parse_retry_after

HOSTS = ("localhost",)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    def sh(*args):
        subprocess.run(args, cwd=str(d), check=True, capture_output=True)
    # Python 3.13+ enables strict X.509 checks: the CA needs keyUsage and the
    # leaf needs an authority key identifier, as real enterprise roots do.
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
       "-days", "2", "-subj", "/CN=Test Inspection Root",
       "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr",
       "-subj", "/CN=localhost")
    with open(os.path.join(str(d), "ext.cnf"), "w") as fh:
        fh.write("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                 "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
       "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf")
    return {"ca": os.path.join(str(d), "ca.pem"), "cert": os.path.join(str(d), "srv.pem"),
            "key": os.path.join(str(d), "srv.key")}


class Handler(http.server.BaseHTTPRequestHandler):
    hits = {}

    def log_message(self, *a):
        pass

    def do_GET(self):
        Handler.hits[self.path] = Handler.hits.get(self.path, 0) + 1
        Handler.last_host = self.headers.get("Host")
        n = Handler.hits[self.path]
        if self.path == "/ok":
            if self.headers.get("If-None-Match") == '"v1"':
                self.send_response(304); self.end_headers(); return
            self._send(200, b"<html><body>ok</body></html>", etag='"v1"')
        elif self.path == "/flaky":
            if n == 1:
                self.send_response(429); self.send_header("Retry-After", "0"); self.end_headers(); return
            if n == 2:
                self.send_response(503); self.end_headers(); return
            self._send(200, b"<html>ok</html>")
        elif self.path == "/always500":
            self.send_response(500); self.end_headers()
        elif self.path == "/login":
            self._send(200, b"<html><head><title>Sign in</title></head><body></body></html>")
        elif self.path == "/json":
            self._send(200, b"{}", ctype="application/json")
        elif self.path == "/big":
            self._send(200, b"<html>" + b"x" * 200000 + b"</html>")
        elif self.path == "/redirect-evil":
            self.send_response(302); self.send_header("Location", "https://evil.example/"); self.end_headers()
        elif self.path == "/redirect-http":
            self.send_response(302); self.send_header("Location", "http://localhost/ok"); self.end_headers()
        else:
            self.send_response(404); self.end_headers()

    def _send(self, code, body, ctype="text/html; charset=utf-8", etag=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", etag)
        self.end_headers()
        self.wfile.write(body)


class TLSServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


@pytest.fixture(scope="module")
def server(pki):
    srv = TLSServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki["cert"], pki["key"])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield "https://localhost:%d" % srv.server_address[1]
    srv.shutdown()


class ProxyHandler(socketserver.BaseRequestHandler):
    """Minimal CONNECT proxy requiring Basic auth user:s3cret."""
    seen_auth = []

    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n")[0].decode()
        lines = head.split("\r\n")
        method, target, _ = lines[0].split(" ")
        hdrs = dict((l.split(":", 1)[0].lower(), l.split(":", 1)[1].strip()) for l in lines[1:] if ":" in l)
        ProxyHandler.seen_auth.append(hdrs.get("proxy-authorization"))
        expected = "Basic " + base64.b64encode(b"user:s3cret").decode()
        if hdrs.get("proxy-authorization") != expected:
            self.request.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n"
                                 b"Content-Length: 0\r\n\r\n")
            return
        host, port = target.split(":")
        upstream = socket.create_connection(("127.0.0.1", int(port)))
        self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        socks = [self.request, upstream]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 5)
                if not r:
                    break
                for s in r:
                    buf = s.recv(65536)
                    if not buf:
                        return
                    (upstream if s is self.request else self.request).sendall(buf)
        finally:
            upstream.close()


@pytest.fixture(scope="module")
def proxy():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), ProxyHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


def client(pki, **kw):
    profile = kw.pop("profile", None) or ProxyProfile(ca_bundle=pki["ca"])
    kw.setdefault("sleep", lambda s: None)
    return HttpClient(profile=profile, approved_hosts=HOSTS, timeout=5, **kw)


def test_ca_failure_without_enterprise_bundle(server):
    with pytest.raises(FetchError) as exc:
        HttpClient(profile=ProxyProfile(), approved_hosts=HOSTS, timeout=5).fetch(server + "/ok")
    assert exc.value.code == "tls_verification_failed"


def test_success_with_enterprise_ca_and_conditional_304(server, pki):
    c = client(pki)
    r = c.fetch(server + "/ok")
    assert r.status == 200 and r.etag == '"v1"'
    r2 = c.fetch(server + "/ok", etag='"v1"')
    assert r2.not_modified


def test_hostname_mismatch_rejected(server, pki):
    port = server.rsplit(":", 1)[1]
    c = HttpClient(profile=ProxyProfile(ca_bundle=pki["ca"]), approved_hosts=("127.0.0.1",), timeout=5)
    with pytest.raises(FetchError) as exc:
        c.fetch("https://127.0.0.1:%s/ok" % port)
    assert exc.value.code == "tls_verification_failed"


def test_429_then_503_then_success(server, pki):
    slept = []
    r = client(pki, sleep=slept.append).fetch(server + "/flaky")
    assert r.status == 200 and r.attempts == 3 and slept[0] == 0


def test_5xx_exhausts_retries(server, pki):
    with pytest.raises(FetchError) as exc:
        client(pki, max_retries=2).fetch(server + "/always500")
    assert exc.value.code == "server_error" and exc.value.status == 500
    assert Handler.hits["/always500"] == 3


@pytest.mark.parametrize("path,code", [
    ("/login", "login_page_detected"),
    ("/json", "unexpected_content_type"),
    ("/big", "response_too_large"),
    ("/redirect-evil", "redirect_not_approved"),
    ("/redirect-http", "redirect_not_approved"),
])
def test_rejections(server, pki, path, code):
    with pytest.raises(FetchError) as exc:
        client(pki, max_bytes=100000).fetch(server + path)
    assert exc.value.code == code


def test_unapproved_source_rejected(pki):
    with pytest.raises(FetchError) as exc:
        client(pki).fetch("https://evil.example/")
    assert exc.value.code == "source_not_approved"


def test_authenticated_proxy(server, pki, proxy):
    prof = ProxyProfile("corp", proxy_url=proxy, username="user", password="s3cret", ca_bundle=pki["ca"])
    ProxyHandler.seen_auth[:] = []
    r = client(pki, profile=prof).fetch(server + "/ok")
    assert r.status == 200
    # Proves the request traversed the proxy despite no_proxy in the environment.
    assert ProxyHandler.seen_auth == ["Basic " + base64.b64encode(b"user:s3cret").decode()]
    # Origin Host header, not the proxy address (regression: real proxies reject it).
    assert Handler.last_host == server.split("//", 1)[1]


def test_direct_mode_ignores_environment_proxy(server, pki, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert client(pki).fetch(server + "/ok").status == 200


def test_https_proxy_scheme_rejected(server, pki):
    prof = ProxyProfile("corp", proxy_url="https://proxy.internal:8443", ca_bundle=pki["ca"])
    with pytest.raises(FetchError) as exc:
        client(pki, profile=prof).fetch(server + "/ok")
    assert exc.value.code == "proxy_config_invalid"


def test_proxy_auth_failure_does_not_leak_secret(server, pki, proxy):
    prof = ProxyProfile("corp", proxy_url=proxy, username="user", password="WRONG-secret", ca_bundle=pki["ca"])
    with pytest.raises(FetchError) as exc:
        before = len(ProxyHandler.seen_auth)
        client(pki, profile=prof, max_retries=3).fetch(server + "/ok")
    assert "WRONG-secret" not in str(exc.value) and "WRONG-secret" not in repr(prof)
    # A refused CONNECT is reported precisely and never retried (account lockout).
    assert exc.value.code == "proxy_auth_required" and exc.value.status == 407
    assert len(ProxyHandler.seen_auth) - before == 1


def test_truncated_response_is_retryable_network_error(pki, monkeypatch):
    import http.client
    from release_inventory import http_client as hc

    calls = []

    class Opener(object):
        def open(self, req, timeout=None):
            calls.append(1)
            raise http.client.IncompleteRead(b"partial")
    c = client(pki, max_retries=2)
    monkeypatch.setattr(hc.HttpClient, "_build_opener", lambda self: Opener())
    with pytest.raises(FetchError) as exc:
        c.fetch("https://%s/x" % HOSTS[0])
    assert exc.value.code == "network_error" and len(calls) == 3


def test_retry_after_parsing():
    assert parse_retry_after("7") == 7
    assert parse_retry_after("99999") == 300
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now=1445412470) == 10
    assert parse_retry_after("garbage") is None


def test_profile_resolution(tmp_path, pki):
    (tmp_path / "default").mkdir()
    (tmp_path / "local").mkdir()
    (tmp_path / "default" / "release_inventory.conf").write_text("[general]\nca_bundle =\n")
    (tmp_path / "local" / "release_inventory.conf").write_text(
        "[proxy:corporate]\nproxy_url = http://proxy.internal:8080\nusername = svc\nca_bundle = %s\n"
        "[proxy:open]\nproxy_url = http://proxy.internal:3128\n" % pki["ca"])
    store = {("licoryx_splunk_release_inventory", "svc"): "pw"}
    lookup = lambda realm, user: store.get((realm, user))
    p = config.resolve_profile("corporate", lookup, str(tmp_path))
    assert p.mode == "authenticated_proxy" and p.password == "pw" and "pw" not in repr(p)
    assert config.resolve_profile("open", lookup, str(tmp_path)).mode == "proxy"
    assert config.resolve_profile("direct", lookup, str(tmp_path)).mode == "direct"
    with pytest.raises(config.ConfigError):
        config.resolve_profile("nope", lookup, str(tmp_path))
    with pytest.raises(config.ConfigError):
        config.resolve_profile("corporate", lambda r, u: None, str(tmp_path))
    assert config.profile_names(str(tmp_path)) == {"corporate", "open"}
