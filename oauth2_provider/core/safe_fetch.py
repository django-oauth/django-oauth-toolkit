"""
SSRF-hardened outbound HTTPS fetching.

Shared by features that fetch documents from URLs controlled by OAuth clients:
Client ID Metadata Documents (``cimd.py``) and RFC 7523 ``jwks_uri`` key sets
(``client_assertions.py``). Such fetches happen inside request handling, so
the helpers here are hardened against SSRF (https only, resolve and validate
the target IP once then connect to that same IP, no redirects, tight
timeouts, response size caps).

Callers pass their own exception class so failures surface as the feature's
native error type (e.g. ``CIMDError``); everything raised here is an instance
of that class (or of :class:`SafeFetchError` by default).
"""

import contextlib
import contextvars
import ipaddress
import json
import logging
import socket
import ssl
import time
import weakref
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import urlsplit

import urllib3

from oauth2_provider.core.deadline import DeadlineWatchdog


log = logging.getLogger(__name__)

# Whether the "no wall-clock deadline" warning has been logged at WARNING in
# this process; later occurrences are logged at DEBUG, since an outside client
# that can trigger fetches could otherwise flood the log with it.
_warned_without_deadline = False

# NAT64 well-known prefix (RFC 6052): 64:ff9b::/96 addresses embed an IPv4 in
# their low 32 bits, so they must be decoded before the public-IP check.
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

JSON_ACCEPT = "application/json, application/*+json"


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


class _Attempt:
    """A fetch attempt's watchdog, and whether any socket was handed to it."""

    __slots__ = ("watchdog", "watched")

    def __init__(self, watchdog: DeadlineWatchdog) -> None:
        self.watchdog = watchdog
        self.watched = False


# The fetch attempt running in this thread (or greenlet), for the
# wrap_socket() override below. A context variable, not an attribute of the
# SSLContext, because the same context may serve concurrent fetches (if
# ssl.create_default_context is replaced with one returning a shared context).
_CURRENT_ATTEMPT: contextvars.ContextVar[_Attempt | None] = contextvars.ContextVar(
    "_CURRENT_ATTEMPT", default=None
)


def _install_watching_wrap_socket(ssl_context: ssl.SSLContext) -> None:
    """Make *ssl_context* hand each socket it wraps to the current attempt's watchdog.

    urllib3 makes every HTTPS connection's TLS socket by calling the public
    ``SSLContext.wrap_socket()`` on the context it is given, with the plain,
    connected socket, which is what the watchdog needs (a wrapped
    ``SSLSocket`` cannot be dup'd). Overriding that method on the context lets
    the deadline cover the connection without relying on urllib3 internals,
    whatever connection class urllib3 is configured with. The override stays
    installed and passes sockets straight through when no attempt is running,
    so concurrent fetches sharing a context never undo each other's.
    """
    earlier = vars(ssl_context).get("wrap_socket")
    if getattr(earlier, "_watches_fetch_deadline", False):
        return
    # The override lives in the context's own __dict__, so it holds the context
    # weakly: a strong reference (the bound wrap_socket method, say) would make
    # a cycle and leave each fetch's context, CA store included, to the cyclic
    # garbage collector instead of freeing it when the fetch ends.
    context_ref = weakref.ref(ssl_context)

    def watched_wrap_socket(sock: socket.socket, *args: Any, **kwargs: Any) -> ssl.SSLSocket:
        attempt = _CURRENT_ATTEMPT.get()
        if attempt is not None:
            attempt.watchdog.watch(sock)
            attempt.watched = True
        if earlier is not None:
            # An override someone installed before this one.
            return earlier(sock, *args, **kwargs)
        context = context_ref()
        return type(context).wrap_socket(context, sock, *args, **kwargs)

    watched_wrap_socket._watches_fetch_deadline = True  # type: ignore[attr-defined]
    ssl_context.wrap_socket = watched_wrap_socket  # type: ignore[method-assign]


@contextlib.contextmanager
def _watching_wrapped_sockets(ssl_context: ssl.SSLContext, watchdog: DeadlineWatchdog) -> Iterator[_Attempt]:
    """Hand each socket *ssl_context* wraps in this thread to *watchdog*, before TLS takes it over.

    Yields the attempt, whose ``watched`` says whether any socket reached the
    watchdog.
    """
    _install_watching_wrap_socket(ssl_context)
    attempt = _Attempt(watchdog)
    token = _CURRENT_ATTEMPT.set(attempt)
    try:
        yield attempt
    finally:
        _CURRENT_ATTEMPT.reset(token)


def _log_without_deadline(hostname: str, timeout: float) -> None:
    global _warned_without_deadline
    level = logging.DEBUG if _warned_without_deadline else logging.WARNING
    _warned_without_deadline = True
    log.log(
        level,
        "Fetch from %r has no wall-clock deadline: its connection was not made through the "
        "SSLContext's wrap_socket(), so a server sending its response slowly can hold this worker "
        "past the %s second timeout. Later fetches without one are logged at DEBUG.",
        hostname,
        timeout,
    )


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
    URL is invalid, resolution fails, every address attempt errors, or
    *timeout* seconds pass: the timeout bounds the fetch in wall-clock time,
    across every address and including *read_response*. DNS resolution counts
    against it but is bounded only by the system resolver, since
    ``getaddrinfo`` takes no timeout.

    Once the deadline has cut the connection off, a short read can look like
    a complete response, so whatever *read_response* does after that is
    treated as a timeout: its result is discarded, and a urllib3 error or an
    *exc_class* error it raises becomes the timeout error. That holds even if
    the body had been read in full before the deadline and only the callback's
    own work ran past it, so keep slow work (parsing aside) out of
    *read_response*. Any other exception it raises propagates unchanged.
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

    # One deadline shared across DNS resolution and every IP attempt. A
    # hostname can resolve to many public IPs; giving each attempt its own
    # total=timeout would let N addresses hold a worker for N × timeout. Each
    # attempt instead gets only the remaining budget, so the whole fetch stays
    # bounded by *timeout* regardless of address count.
    deadline = time.monotonic() + timeout

    ips = resolve_and_validate(parsed.hostname, port, exc_class=exc_class)

    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    # parsed.netloc is the authority minus userinfo (already rejected), so it
    # carries the port and IPv6 brackets that the Host header needs.
    # The structured-suffix range is advertised because JSON readers accept
    # application/<subtype>+json, and a server honouring Accept strictly could
    # otherwise answer 406.
    headers = {"Host": parsed.netloc, "Accept": accept}
    ssl_context = ssl.create_default_context()

    last_exc = None
    for ip in ips:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # Connect to the validated IP (host=ip). The urllib3 timeouts bound
        # the connect and each individual socket read, but a read timeout
        # restarts whenever a byte arrives, so they can't stop a server that
        # drips its headers or body. The watchdog shuts the socket down when
        # the shared deadline passes, which bounds the attempt (TLS handshake,
        # headers and every body read made by read_response) in wall-clock
        # time.
        try:
            watchdog = DeadlineWatchdog(remaining)
        except RuntimeError as exc:
            # The process could not start the watchdog thread.
            raise exc_class(f"could not fetch document: {exc}") from exc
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
            with _watching_wrapped_sockets(ssl_context, watchdog) as attempt:
                response = pool.urlopen(
                    "GET",
                    path,
                    headers=headers,
                    redirect=False,
                    preload_content=False,
                )
            if not attempt.watched:
                # Every attempt opens a new connection, so its socket should
                # have reached the watchdog through ssl_context.wrap_socket().
                # If the transport wrapped it some other way (a newer urllib3,
                # a replaced connection class), nothing errors: the fetch just
                # runs on per-read timeouts that a slow-drip server can extend.
                _log_without_deadline(parsed.hostname, timeout)
            try:
                result = read_response(response)
            finally:
                response.release_conn()
        except (urllib3.exceptions.HTTPError, exc_class) as exc:
            # A shutdown by the watchdog surfaces as whatever the interrupted
            # read makes of an early EOF (a protocol error, or a truncated
            # body that read_response rejects); report it as the timeout it
            # is.
            if watchdog.cancel():
                raise exc_class(f"could not fetch document: timed out after {timeout} seconds") from exc
            if not isinstance(exc, urllib3.exceptions.HTTPError):
                raise
            last_exc = exc
        else:
            # An EOF forced by the watchdog can end a body that has no
            # Content-Length early without any error, so a result read after
            # the deadline may be truncated.
            if watchdog.cancel():
                raise exc_class(f"could not fetch document: timed out after {timeout} seconds")
            return result
        finally:
            watchdog.cancel()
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
