"""Bounded, verified HTTPS metadata client.

* TLS certificate and hostname verification are always on; a CA bundle
  (e.g. the enterprise Zscaler root) may be added, never removed.
* Redirects are HTTPS-only and restricted to approved source hosts.
* Response size, request duration and retries are bounded.  HTTP 429 honours
  Retry-After; transient network errors and 5xx back off with jitter.
* Conditional requests (ETag / Last-Modified) are supported.
* Login pages and unexpected content types are rejected.
* Proxy credentials never appear in logs, errors or events.
"""

import base64
import email.utils
import http.client
import random
import re
import socket
import ssl
import time

try:
    import urllib.error as urlerror
    import urllib.request as urlrequest
    from urllib.parse import urlsplit
except ImportError:  # pragma: no cover
    raise

from . import APP_NAME, APP_VERSION

DEFAULT_APPROVED_HOSTS = ("www.splunk.com", "advisory.splunk.com")
USER_AGENT = "%s/%s (metadata collector)" % (APP_NAME, APP_VERSION)
MAX_RETRY_AFTER = 300
HTML_TYPES = ("text/html", "application/xhtml+xml")
FEED_TYPES = ("application/rss+xml", "application/atom+xml", "application/xml", "text/xml")
TRANSIENT_STATUS = (500, 502, 503, 504)

# Login or IdP interstitial detection (HTML only; feeds are never checked,
# because item titles such as "... unauthenticated ..." are legitimate).
# A page counts as a login page when its first <title> *starts* with a
# sign-in phrase and the page has a password field, or when a form posts to
# a known IdP.  Advisory titles that merely mention authentication, and
# vendor pages that carry a sign-in modal, do not match.  Content validation
# in the collectors rejects anything else that is suspiciously incomplete.
_TITLE_RE = re.compile(br"<title[^>]*>\s*([^<]{0,300})", re.I)
_LOGIN_TITLE_RE = re.compile(br"(?:log[\s-]?in|sign[\s-]?in|single sign[\s-]?on|authentication required)\b", re.I)
_PASSWORD_FIELD_RE = re.compile(br"<input[^>]+type\s*=\s*[\"']?password", re.I)
_IDP_FORM_RE = re.compile(br"<form[^>]+action\s*=\s*[\"'][^\"']*(?:okta|auth0|saml|zscaler)[^\"']*", re.I)
_TUNNEL_STATUS_RE = re.compile(r"Tunnel connection failed: (\d{3})")


def looks_like_login_page(body):
    head = body[:200000]
    if _IDP_FORM_RE.search(head):
        return True
    title = _TITLE_RE.search(head)
    return bool(title and _LOGIN_TITLE_RE.match(title.group(1)) and _PASSWORD_FIELD_RE.search(head))


class FetchError(Exception):
    """Safe error: ``code`` is a fixed token suitable for health events."""

    def __init__(self, code, message="", status=None, retryable=False):
        Exception.__init__(self, message or code)
        self.code = code
        self.status = status
        self.retryable = retryable


class FetchResult(object):
    def __init__(self, status, body, headers, final_url, elapsed, attempts):
        self.status = status
        self.body = body
        self.headers = headers
        self.final_url = final_url
        self.elapsed = elapsed
        self.attempts = attempts

    @property
    def not_modified(self):
        return self.status == 304

    @property
    def etag(self):
        return self.headers.get("ETag")

    @property
    def last_modified(self):
        return self.headers.get("Last-Modified")

    def text(self):
        charset = "utf-8"
        ctype = self.headers.get("Content-Type", "")
        m = re.search(r"charset=([\w.-]+)", ctype, re.I)
        if m:
            charset = m.group(1)
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


class ProxyProfile(object):
    """Resolved proxy profile.  ``password`` comes from credential storage."""

    def __init__(self, name="direct", proxy_url=None, username=None, password=None, ca_bundle=None):
        self.name = name
        self.proxy_url = proxy_url
        self.username = username
        self.password = password
        self.ca_bundle = ca_bundle

    @property
    def mode(self):
        if not self.proxy_url:
            return "direct"
        return "authenticated_proxy" if self.username else "proxy"

    def __repr__(self):  # never reveal secrets
        return "ProxyProfile(name=%r, mode=%r)" % (self.name, self.mode)


class _ExplicitProxyHandler(urlrequest.BaseHandler):
    """Tunnel every HTTPS request through the configured proxy.

    urllib's ProxyHandler consults *_proxy / no_proxy environment variables
    even for explicit proxies, which could silently bypass the enterprise
    proxy.  This handler ignores the environment entirely.  Credentials are
    sent only as a Proxy-Authorization header on the CONNECT request.
    """

    handler_order = 100  # before the HTTPS handler opens the connection

    def __init__(self, hostport, auth_header=None):
        self.hostport = hostport
        self.auth_header = auth_header

    def https_request(self, req):
        if not req.has_proxy():
            # Fix the origin Host header before set_proxy() rewrites req.host
            # to the proxy address (urllib derives Host from req.host later).
            if not req.has_header("Host"):
                req.add_unredirected_header("Host", req.host)
            if self.auth_header:
                req.add_unredirected_header("Proxy-Authorization", self.auth_header)
            req.set_proxy(self.hostport, "http")
        return req


def _proxy_handlers(profile):
    # An empty ProxyHandler disables environment proxies in every mode.
    handlers = [urlrequest.ProxyHandler({})]
    if not profile.proxy_url:
        return handlers
    parts = urlsplit(profile.proxy_url)
    # The proxy hop is plain HTTP CONNECT; end-to-end TLS to the vendor host
    # is still fully verified inside the tunnel.
    if parts.scheme != "http" or not parts.hostname or parts.username or parts.password:
        raise FetchError("proxy_config_invalid")
    hostport = "%s:%d" % (parts.hostname, parts.port or 80)
    auth = None
    if profile.username:
        token = base64.b64encode(("%s:%s" % (profile.username, profile.password or "")).encode("utf-8"))
        auth = "Basic " + token.decode("ascii")
    handlers.append(_ExplicitProxyHandler(hostport, auth))
    return handlers


def build_ssl_context(ca_bundle=None):
    ctx = ssl.create_default_context()
    if ca_bundle:
        ctx.load_verify_locations(cafile=ca_bundle)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _RestrictedRedirect(urlrequest.HTTPRedirectHandler):
    def __init__(self, approved_hosts):
        self.approved_hosts = set(h.lower() for h in approved_hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urlsplit(newurl)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or host not in self.approved_hosts:
            raise FetchError("redirect_not_approved", "redirect to unapproved host", status=code)
        return urlrequest.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


def parse_retry_after(value, now=None):
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(int(value), MAX_RETRY_AFTER)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    now = now if now is not None else time.time()
    return max(0, min(int(when.timestamp() - now), MAX_RETRY_AFTER))


def backoff_delay(attempt, base=2.0, cap=60.0, rng=random.random):
    return min(cap, base * (2 ** attempt)) * (0.5 + rng() / 2.0)


class HttpClient(object):
    def __init__(self, profile=None, timeout=30, max_retries=3, max_bytes=8 * 1024 * 1024,
                 max_duration=180, approved_hosts=DEFAULT_APPROVED_HOSTS, sleep=time.sleep,
                 opener=None):
        self.profile = profile or ProxyProfile()
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_bytes = max_bytes
        self.max_duration = max_duration
        self.approved_hosts = tuple(approved_hosts)
        self.sleep = sleep
        self._opener = opener

    def _build_opener(self):
        if self._opener is None:
            ctx = build_ssl_context(self.profile.ca_bundle)
            handlers = _proxy_handlers(self.profile) + [
                urlrequest.HTTPSHandler(context=ctx),
                _RestrictedRedirect(self.approved_hosts),
            ]
            self._opener = urlrequest.build_opener(*handlers)
        return self._opener

    def fetch(self, url, accept_types=HTML_TYPES, etag=None, last_modified=None):
        parts = urlsplit(url)
        if parts.scheme != "https" or (parts.hostname or "").lower() not in self.approved_hosts:
            raise FetchError("source_not_approved")
        opener = self._build_opener()
        started = time.time()
        attempt = 0
        while True:
            headers = {"User-Agent": USER_AGENT, "Accept": ", ".join(accept_types) + ";q=1.0, */*;q=0.1"}
            if etag:
                headers["If-None-Match"] = etag
            if last_modified:
                headers["If-Modified-Since"] = last_modified
            req = urlrequest.Request(url, headers=headers, method="GET")
            delay = None
            try:
                resp = opener.open(req, timeout=self.timeout)
                try:
                    body = self._read_bounded(resp, started)
                    status = resp.getcode()
                    final_url = resp.geturl()
                    resp_headers = dict(resp.headers.items())
                finally:
                    resp.close()
                if len(body) > self.max_bytes:
                    raise FetchError("response_too_large", status=status)
                result = FetchResult(status, body, resp_headers, final_url, time.time() - started, attempt + 1)
                self._validate(result, accept_types)
                return result
            except urlerror.HTTPError as exc:
                try:
                    exc.close()
                except Exception:  # pragma: no cover - best effort
                    pass
                if exc.code == 304:
                    return FetchResult(304, b"", dict(exc.headers.items()) if exc.headers else {}, url,
                                       time.time() - started, attempt + 1)
                if exc.code in (401, 403, 407):
                    code = "proxy_auth_required" if exc.code == 407 else "access_denied"
                    raise FetchError(code, status=exc.code)
                if exc.code == 429:
                    delay = parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
                    if delay is None:
                        delay = backoff_delay(attempt)
                    error = FetchError("rate_limited", status=429, retryable=True)
                elif exc.code in TRANSIENT_STATUS:
                    error = FetchError("server_error", status=exc.code, retryable=True)
                else:
                    raise FetchError("http_status_%d" % exc.code, status=exc.code)
            except FetchError:
                raise
            except urlerror.URLError as exc:
                reason = exc.reason
                if isinstance(reason, FetchError):
                    raise reason
                if isinstance(reason, ssl.SSLError) or isinstance(reason, ssl.CertificateError):
                    raise FetchError("tls_verification_failed")
                # A proxy refusing CONNECT surfaces as OSError text, never as
                # HTTPError.  Do not retry bad credentials (account lockout).
                tunnel = _TUNNEL_STATUS_RE.search(str(reason))
                if tunnel and tunnel.group(1) == "407":
                    raise FetchError("proxy_auth_required", status=407)
                if tunnel and tunnel.group(1) in ("401", "403"):
                    raise FetchError("proxy_access_denied", status=int(tunnel.group(1)))
                if isinstance(reason, (socket.timeout, TimeoutError)):
                    error = FetchError("timeout", retryable=True)
                else:
                    error = FetchError("network_error", retryable=True)
            except http.client.HTTPException:
                # IncompleteRead, BadStatusLine, LineTooLong: truncated or garbled reply.
                error = FetchError("network_error", retryable=True)
            except (socket.timeout, TimeoutError):
                error = FetchError("timeout", retryable=True)
            except ssl.SSLError:
                raise FetchError("tls_verification_failed")
            except (ConnectionError, OSError):
                error = FetchError("network_error", retryable=True)

            if attempt >= self.max_retries:
                raise error
            if delay is None:
                delay = backoff_delay(attempt)
            if time.time() - started + delay > self.max_duration:
                raise FetchError("duration_exceeded", status=error.status)
            self.sleep(delay)
            attempt += 1

    def _read_bounded(self, resp, started):
        """Read at most max_bytes + 1, giving up once max_duration has passed.

        The socket timeout only bounds each read, so a slow-drip response
        could otherwise hold the stanza lock indefinitely.
        """
        chunks = []
        total = 0
        limit = self.max_bytes + 1
        while total < limit:
            chunk = resp.read(min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if time.time() - started > self.max_duration:
                raise FetchError("duration_exceeded")
        return b"".join(chunks)

    def _validate(self, result, accept_types):
        final = urlsplit(result.final_url)
        if final.scheme != "https" or (final.hostname or "").lower() not in self.approved_hosts:
            raise FetchError("redirect_not_approved", status=result.status)
        if result.status != 200:
            raise FetchError("http_status_%d" % result.status, status=result.status)
        ctype = result.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if ctype not in accept_types:
            raise FetchError("unexpected_content_type", status=result.status)
        if not result.body.strip():
            raise FetchError("empty_response", status=result.status)
        if re.search(r"/(?:login|signin|sso)\b", final.path, re.I):
            raise FetchError("login_page_detected", status=result.status)
        if ctype in HTML_TYPES and looks_like_login_page(result.body):
            raise FetchError("login_page_detected", status=result.status)
