"""
SSRF-hardened outbound HTTPS fetching.

Shared by features that fetch documents from URLs controlled by OAuth clients:
Client ID Metadata Documents (``cimd.py``) and RFC 7523 ``jwks_uri`` key sets
(``client_assertions.py``). Such fetches happen inside request handling, so
the helpers here are hardened against SSRF (https only, resolve and validate
the target IP once then connect to that same IP, no redirects, tight
timeouts, response size caps). :func:`post_form` applies the same address
rules to a notification POSTed to a URL a client registered, OpenID Connect
Back-Channel Logout's logout request among them.

Callers pass their own exception class so failures surface as the feature's
native error type (e.g. ``CIMDError``); everything raised here is an instance
of that class (or of :class:`SafeFetchError` by default).
"""

import contextlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import urllib3


# NAT64 well-known prefix (RFC 6052): 64:ff9b::/96 addresses embed an IPv4 in
# their low 32 bits, so they must be decoded before the public-IP check.
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

JSON_ACCEPT = "application/json, application/*+json"

# A "%" that does not start a valid percent-escape.
_STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


class SafeFetchError(Exception):
    """A document could not be safely fetched.

    The message is safe to log but should never be returned to the client.
    """


def ip_is_public(ip_str):
    """Return True only for a globally routable address.

    ``ipaddress.is_global`` excludes private, loopback, link-local (including
    the 169.254.169.254 cloud-metadata address), CGNAT, multicast, reserved and
    unspecified ranges. But several IPv6 forms embed an IPv4 address that
    ``is_global`` can misjudge — IPv4-mapped ``::ffff:0:0/96`` (only fixed in
    newer CPython patch levels), 6to4, Teredo ``2001::/32``, and the NAT64
    well-known prefix ``64:ff9b::/96`` — so decode the embedded IPv4 and judge
    that instead. Otherwise a crafted AAAA record could smuggle an internal
    IPv4 (e.g. the cloud-metadata address) past the allowlist.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        teredo = ip.teredo
        if teredo is not None:
            # (server, de-obfuscated client) IPv4 pair; both must be public.
            return all(part.is_global for part in teredo)
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and ip in NAT64_PREFIX:
            # The low 32 bits of a 64:ff9b::/96 address are the embedded IPv4.
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            ip = embedded
    return ip.is_global


def resolve_and_validate(hostname, port, *, exc_class=SafeFetchError):
    """Resolve *hostname* and return its validated IPs, or raise *exc_class*.

    Every resolved address must be public; if any is internal we refuse the
    whole host rather than cherry-pick a good one, so a split public/private
    result can't smuggle a connection to an internal service.
    """
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise exc_class(f"could not resolve host: {exc}") from exc
    ips = []
    for info in infos:
        ip = info[4][0]
        if not ip_is_public(ip):
            raise exc_class(f"host resolves to a non-public address ({ip})")
        ips.append(ip)
    if not ips:
        raise exc_class("host did not resolve to any address")
    return ips


def fetch_https_document(url, *, timeout, read_response, exc_class=SafeFetchError, accept=JSON_ACCEPT):
    """GET *url* with SSRF pinning and hand the urllib3 response to *read_response*.

    The URL must be https with a hostname. Every address the host resolves to
    is validated as public before any connection is made, and each attempt
    connects to a validated IP directly — SNI, certificate verification and the
    Host header all use the real hostname, so a second DNS lookup can't rebind
    the connection to another address. Redirects are never followed.

    *read_response* receives the (unread, streaming) response of the first
    attempt that yields one and its return value is returned; it must enforce
    the caller's own status/size/content checks. Raises *exc_class* when the
    URL is invalid, resolution fails, or every address attempt errors.
    """
    # urlsplit, not urlparse: urlparse splits a legacy ";params" component off
    # the last path segment, which would silently drop it from the fetched
    # target; urlsplit keeps the path verbatim.
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise exc_class("URL must use the https scheme")
    if not parsed.hostname:
        raise exc_class("URL must contain a host")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise exc_class("URL has an invalid port") from exc
    # Presence check, not truthiness: https://@example.com/ has an empty but
    # present userinfo component (and would leak the "@" into the Host header
    # via parsed.netloc).
    if parsed.username is not None or parsed.password is not None:
        raise exc_class("URL must not contain a userinfo component")

    ips = resolve_and_validate(parsed.hostname, port, exc_class=exc_class)

    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    # parsed.netloc is the authority minus userinfo (already rejected), so it
    # carries the port and IPv6 brackets that the Host header needs.
    # The structured-suffix range is advertised because JSON readers accept
    # application/<subtype>+json, and a server honouring Accept strictly could
    # otherwise answer 406.
    headers = {"Host": parsed.netloc, "Accept": accept}
    ssl_context = ssl.create_default_context()

    # One deadline shared across every IP attempt. A hostname can resolve to
    # many public IPs; giving each attempt its own total=timeout would let N
    # addresses hold a worker for N × timeout. Each attempt instead gets only
    # the remaining budget, so the whole fetch stays bounded by *timeout*
    # regardless of address count.
    deadline = time.monotonic() + timeout

    last_exc = None
    for ip in ips:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # Connect to the validated IP (host=ip); total=remaining bounds this
        # attempt (connect + all reads) to the shared deadline, so a slow-drip
        # body can't hold the worker past it.
        pool = urllib3.HTTPSConnectionPool(
            host=ip,
            port=port,
            timeout=urllib3.Timeout(connect=remaining, read=remaining, total=remaining),
            retries=False,
            maxsize=1,
            ssl_context=ssl_context,
            server_hostname=parsed.hostname,
        )
        try:
            response = pool.urlopen(
                "GET",
                path,
                headers=headers,
                redirect=False,
                preload_content=False,
            )
            try:
                return read_response(response)
            finally:
                response.release_conn()
        except urllib3.exceptions.HTTPError as exc:
            last_exc = exc
        finally:
            pool.close()
    if last_exc is None:
        raise exc_class("could not fetch document: timeout budget exhausted before any connection attempt")
    raise exc_class(f"could not fetch document: {last_exc}")


def media_type_is_json(content_type):
    """True for application/json and RFC 6839 application/<subtype>+json."""
    media_type = (content_type or "").split(";")[0].strip().lower()
    return media_type == "application/json" or (
        media_type.startswith("application/") and media_type.endswith("+json")
    )


def read_json_document(
    response: urllib3.response.HTTPResponse, *, max_size: int, exc_class: type[Exception] = SafeFetchError
) -> tuple[dict[str, Any], Mapping[str, str]]:
    """Read an unread urllib3 *response* as a JSON object.

    Enforces HTTP 200, a JSON media type, the *max_size* byte cap and that the
    body is a JSON object, raising *exc_class* otherwise. Returns
    ``(data, response_headers)``. Used by :func:`fetch_https_json`, and by
    custom fetchers that open the connection themselves. A transport error
    while reading the body (a read timeout, a dropped connection) is raised as
    the ``urllib3.exceptions.HTTPError`` it is; the caller converts it, as
    :func:`fetch_https_document` does.
    """
    if response.status != 200:
        raise exc_class(f"document returned HTTP {response.status}")
    if not media_type_is_json(response.headers.get("Content-Type")):
        raise exc_class(f"document is not JSON (Content-Type: {response.headers.get('Content-Type')!r})")
    body = response.read(max_size + 1)
    if len(body) > max_size:
        raise exc_class("document exceeds the maximum allowed size")
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        # RecursionError: a deeply nested document well within max_size
        # exhausts the parser's recursion limit; it is just as invalid.
        raise exc_class("document is not valid JSON") from exc
    if not isinstance(data, dict):
        raise exc_class("document must be a JSON object")
    return data, response.headers


def fetch_https_json(url, *, timeout, max_size, exc_class=SafeFetchError):
    """Fetch *url* (SSRF-pinned) and return its body as a parsed JSON object.

    Enforces HTTP 200, a JSON media type, the *max_size* byte cap and that the
    body is a JSON object (see :func:`read_json_document`). Returns
    ``(data, response_headers)``.
    """

    def _read(response):
        return read_json_document(response, max_size=max_size, exc_class=exc_class)

    return fetch_https_document(url, timeout=timeout, read_response=_read, exc_class=exc_class)


def post_form(
    url: str,
    fields: Mapping[str, str],
    *,
    timeout: float,
    require_public_address: bool = True,
    exc_class: type[Exception] = SafeFetchError,
) -> tuple[int, http.client.HTTPMessage]:
    """POST *fields* to *url* as ``application/x-www-form-urlencoded``.

    For notifying a URL a client registered, where only the response status matters:
    the body is never read. Returns ``(status, headers)``; redirects are not followed,
    so a 3xx comes back for the caller to judge. Raises *exc_class* for an invalid URL,
    a refused address, a transport failure, or the deadline passing.

    The address rules match :func:`fetch_https_document`: every address the host
    resolves to must be public, and the connection is made to that validated address
    while TLS verification, SNI and the ``Host`` header use the real hostname, so a
    second DNS lookup cannot rebind it. *require_public_address* turns the first rule
    off for a local development setup that delivers to its own loopback interface. It is
    a parameter rather than a setting so that turning it off takes code, as replacing
    the CIMD fetcher does.

    Two things differ. ``http`` is accepted as well as ``https``, because the caller has
    already applied its own scheme policy to the URL. And *timeout* is a wall-clock
    deadline for the HTTP exchange, every address attempt included: a socket timeout is
    per read, so a server answering a byte at a time resets it on every read and can
    hold the caller indefinitely. A watchdog shuts the connection down when the deadline
    passes, which ends a blocked read wherever it is, the TLS handshake included.
    Resolving the host comes first and is bounded by the system resolver's own timeout,
    not by *timeout*.

    An address that cannot be connected to is passed over for the next. Once the request
    has started going out, a failure ends the call instead: the peer may already have
    received it, and sending it to another address would deliver it a second time.

    An internationalised hostname is sent as its A-label, and anything outside ASCII in
    the path or query is percent-encoded, as browsers and ``requests`` do.
    """
    # An infinite deadline overflows the timer and socket timeouts; NaN compares as never
    # reached. Neither is a deadline.
    if not math.isfinite(timeout):
        raise exc_class(f"timeout must be a finite number of seconds, not {timeout!r}")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:  # e.g. an unclosed IPv6 bracket
        raise exc_class(f"URL is invalid: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise exc_class("URL must use the http or https scheme")
    if not parsed.hostname:
        raise exc_class("URL must contain a host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise exc_class("URL has an invalid port") from exc
    if parsed.username is not None or parsed.password is not None:
        raise exc_class("URL must not contain a userinfo component")
    try:
        hostname = _ascii_hostname(parsed.hostname)
    except UnicodeError as exc:
        raise exc_class(f"URL has an invalid host: {exc}") from exc
    # A fully qualified name's trailing dot is for resolution only: certificates and
    # virtual hosts name the host without it, as urllib3 also assumes.
    server_name = hostname.rstrip(".")

    # getaddrinfo() encodes the name itself and raises UnicodeError for one it cannot,
    # such as a label longer than 63 characters.
    try:
        if require_public_address:
            addresses = resolve_and_validate(hostname, port, exc_class=exc_class)
        else:
            addresses = [info[4][0] for info in socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)]
    except (socket.gaierror, UnicodeError) as exc:
        raise exc_class(f"could not resolve host: {exc}") from exc

    target = _encode_target(parsed.path or "/", "/%:@!$&'()*+,;=~")
    if parsed.query:
        target += "?" + _encode_target(parsed.query, "/?%:@!$&'()*+,;=~")
    body = urlencode(fields).encode("ascii")
    host = f"[{server_name}]" if ":" in server_name else server_name
    headers = {
        "Host": f"{host}:{parsed.port}" if parsed.port else host,
        "Content-Type": "application/x-www-form-urlencoded",
        "Connection": "close",
    }

    deadline = time.monotonic() + timeout
    last_exc = None
    for address in addresses:
        if deadline - time.monotonic() <= 0:
            break
        try:
            return _post_to_address(
                address, port, server_name, scheme == "https", target, body, headers, deadline
            )
        except _RequestSent as exc:
            raise exc_class(f"could not post: {exc.failure}") from exc.failure
        except (OSError, http.client.HTTPException, ValueError) as exc:
            last_exc = exc
    if last_exc is None:
        raise exc_class("could not post: timeout budget exhausted before any connection attempt")
    raise exc_class(f"could not post: {last_exc}")


class _RequestSent(Exception):
    """A failure after the request may have reached the peer, so not one to retry."""

    def __init__(self, failure: BaseException) -> None:
        super().__init__(str(failure))
        self.failure = failure


def _post_to_address(
    address: str,
    port: int,
    hostname: str,
    use_tls: bool,
    path: str,
    body: bytes,
    headers: Mapping[str, str],
    deadline: float,
) -> tuple[int, http.client.HTTPMessage]:
    """One attempt of :func:`post_form` against a single resolved *address*."""
    raw = socket.create_connection((address, port), timeout=max(deadline - time.monotonic(), 0.001))
    # The socket timeout alone does not bound the exchange: CPython holds a TLS handshake
    # to it as a whole, but every later read gets it afresh. Wrapping in TLS detaches
    # *raw* from its descriptor, so the watchdog holds a duplicate: shutting that down
    # ends the one connection they share, waking whichever read is blocked on it.
    try:
        watched = raw.dup()
    except OSError:
        raw.close()
        raise
    expired = threading.Event()

    def expire():
        expired.set()
        # The peer may have closed the connection already; it is ended either way.
        with contextlib.suppress(OSError):
            watched.shutdown(socket.SHUT_RDWR)

    watchdog = threading.Timer(max(deadline - time.monotonic(), 0), expire)
    watchdog.daemon = True
    try:
        watchdog.start()
    except RuntimeError as exc:  # "can't start new thread"
        watched.close()
        raw.close()
        # Nothing has been sent, and an OSError is what the caller reports as exc_class.
        raise OSError(f"could not start the deadline watchdog: {exc}") from exc
    sent = False
    try:
        sock = raw
        if use_tls:
            sock = ssl.create_default_context().wrap_socket(raw, server_hostname=hostname)
        conn = http.client.HTTPConnection(hostname, port)
        conn.sock = sock
        try:
            # From here the peer may receive the request, whatever happens next.
            sent = True
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            status, response_headers = response.status, response.headers
            response.close()
        finally:
            conn.close()
    except (OSError, http.client.HTTPException) as exc:
        failure = TimeoutError("deadline exceeded") if expired.is_set() else exc
        if sent:
            raise _RequestSent(failure) from exc
        if failure is not exc:
            raise failure from exc
        raise
    finally:
        # join() as well as cancel(): cancel() does not stop an expire() already running,
        # which must not reach shutdown() after the descriptor is closed and reused.
        watchdog.cancel()
        watchdog.join()
        watched.close()
        raw.close()
    return status, response_headers


def _encode_target(component: str, safe: str) -> str:
    """Percent-encode what is not already a valid character of a URI path or query.

    Existing ``%XX`` escapes and the reserved characters are left alone, so the target
    means what the registered URI meant; a ``%`` that starts no valid escape is encoded
    as ``%25``, and a control character or space cannot reach the request line.
    """
    return quote(_STRAY_PERCENT.sub("%25", component), safe=safe)


def _ascii_hostname(hostname: str) -> str:
    """*hostname* as it goes on the wire: IDNA A-labels, as ``requests`` sends it."""
    if hostname.isascii():
        return hostname
    try:
        import idna
    except ImportError:  # pragma: no cover - requests depends on idna
        return hostname.encode("idna").decode("ascii")
    try:
        return idna.encode(hostname, uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise UnicodeError(str(exc)) from exc
