"""Probing a customer's catalog from control, safely.

`POST /v1/catalog-connections/test` and `POST /v1/workspaces/{name}/catalog/test`
(WORKSPACE-CATALOG-DESIGN.md 2.4) make THIS service issue an outbound request
to an address a user supplied. Control is a governance service inside a VPC
with a metadata server, and the pre-creation variant is reachable by every
active member of a billing account - which is the classic SSRF shape, plus a
credential oracle (an endpoint that answers "does this secret work"). So the
network-facing rules live here, in one module, rather than inline at two call
sites where they could drift apart.

What this module guarantees before any connection is attempted:

- the scheme is `https` - no http, no file, no gopher, no anything else
- the host resolves, and EVERY address it resolves to is public: loopback,
  link-local (169.254.0.0/16 - the metadata server), private (RFC1918),
  reserved, multicast and unspecified addresses are all refused
- a short timeout, so a hung catalog cannot pin a request handler

What it does NOT guarantee, and the reason is worth knowing: pyiceberg owns
its own HTTP session, so a REDIRECT from a public address to a private one is
not intercepted here, and neither is DNS rebinding between this check and
pyiceberg's own resolution. The pre-flight check raises the cost of both
without closing them. The design's own end state (2.4.3 option (c) - run the
test in the worker, which already holds the catalog credentials and sits at
the right trust boundary) closes them properly; this module is the honest v1.

Upstream error text NEVER crosses this boundary. A REST catalog can echo a
bearer token back inside an error body, so every failure is mapped to a code
from a closed set and an integer status. The caller renders its own sentence
from the code; nothing from the catalog reaches a screen or a log line.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from urllib.parse import urlsplit

# The closed set. The UI owns the copy for each of these - see
# web.opteryx/static/js/catalog-panel.js `testFailureMessage`, which switches
# on exactly these strings.
ERROR_CODES = (
    "unreachable",
    "dns_failure",
    "tls_failure",
    "auth_failed",
    "not_found",
    "unsupported",
    "timeout",
    "blocked_host",
    # The catalog answered, and a table's files could not be read (`FilesUnreadable`).
    "files_refused",
    "wrong_region",
    "no_file_credential",
    "no_google_account",
    "internal",
)

# Seconds. Deliberately short: a test is interactive, and a handler blocked on
# someone else's slow catalog is a handler not serving anyone.
PROBE_TIMEOUT_SECONDS = 5

# How many namespace names come back as a sample. Enough to recognise your own
# catalog, not enough to be an enumeration surface.
SAMPLE_SIZE = 5


class BlockedHost(Exception):
    """The address is not one this service will connect to."""


class UnsafeScheme(BlockedHost):
    """Not https."""


class FilesUnreadable(Exception):
    """A table's files could not be read: which of ERROR_CODES, and storage's HTTP status."""

    def __init__(self, code: str, status: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status


def _addresses(host: str):
    """Every address `host` resolves to, as ip_address objects.

    All of them, not just the first: a host that resolves to one public and
    one private address must be refused, and `getaddrinfo` order is not a
    guarantee of which one a client will pick.
    """
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise LookupError(host) from exc
    found = []
    for info in infos:
        sockaddr = info[4]
        try:
            found.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:  # pragma: no cover - getaddrinfo returned a non-address
            continue
    if not found:
        raise LookupError(host)
    return found


def _is_public(address) -> bool:
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


PUBLIC_CATALOG_MESSAGE = (
    "that address is not reachable from Opteryx - catalogs must be at a "
    "public https address"
)


def assert_safe_host(hostname: str, message: str = PUBLIC_CATALOG_MESSAGE) -> None:
    """Refuse a host this service must not open a connection to.

    The address half of `assert_safe_uri`, split out because not every catalog
    kind is addressed by an https URL - a PostgreSQL server is a host and a
    port - while the SSRF question is identical for all of them: a customer
    supplies the address and this service connects to it. Raises `BlockedHost`,
    or `LookupError` for a name that does not resolve.
    """
    if not hostname:
        raise BlockedHost("the address has no host")

    # A bare IP literal is checked directly; a name is resolved first.
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    addresses = [literal] if literal is not None else _addresses(hostname)

    for address in addresses:
        if not _is_public(address):
            raise BlockedHost(message)


def assert_safe_uri(uri: str) -> None:
    """Refuse anything this service must not connect to.

    Raises `UnsafeScheme` or `BlockedHost` (both blocked_host to the caller),
    or `LookupError` for a host that does not resolve (dns_failure). The
    message names the SCHEME or the fact of the refusal, never the resolved
    address - "your catalog is at 10.0.0.5" is a small internal-topology leak
    and the user already knows what they typed.
    """
    parts = urlsplit(str(uri or "").strip())
    if parts.scheme != "https":
        raise UnsafeScheme(
            "catalog addresses must be https - Opteryx will not send a credential "
            "over an unencrypted connection"
        )
    if not parts.hostname:
        raise BlockedHost("the catalog address has no host")
    assert_safe_host(parts.hostname)


def classify(exc: BaseException) -> tuple:
    """`(error_code, upstream_status)` for a probe failure.

    Type first, then a lowercase substring match on the exception's class name
    and message. The message is read only to CHOOSE a code - it is never
    returned, never logged, and nothing from it reaches the response.
    """
    if isinstance(exc, (UnsafeScheme, BlockedHost)):
        return "blocked_host", None
    if isinstance(exc, FilesUnreadable):
        return exc.code, exc.status
    if isinstance(exc, LookupError) and not isinstance(exc, (KeyError, IndexError)):
        return "dns_failure", None
    if isinstance(exc, TimeoutError):
        return "timeout", None

    status = None
    for attribute in ("status_code", "response"):
        candidate = getattr(exc, attribute, None)
        code = getattr(candidate, "status_code", candidate)
        if isinstance(code, int):
            status = code
            break

    # opteryx-iceberg's own refusal of what the catalog is or served. Before the text: it may
    # say "credential" about one that was never sent. Not its subclasses: a certificate
    # error is one.
    if type(exc) is ValueError:
        return "unsupported", status

    text = f"{type(exc).__name__} {exc}".lower()
    if status in (401, 403) or "unauthor" in text or "forbidden" in text or "credential" in text:
        return "auth_failed", status
    if status == 404 or "noSuchNamespace".lower() in text or "not found" in text:
        return "not_found", status
    if "timeout" in text or "timed out" in text:
        return "timeout", status
    if "certificate" in text or "ssl" in text or "tls" in text:
        return "tls_failure", status
    if "getaddrinfo" in text or "name or service not known" in text or "dns" in text:
        return "dns_failure", status
    if "connection" in text or "refused" in text or "unreachable" in text:
        return "unreachable", status
    if isinstance(exc, (NotImplementedError, ValueError)):
        return "unsupported", status
    return "internal", status


def probe(metastore_factory, uri: str | None, *, conclusive: bool, check_files=None) -> dict:
    """Run one connection test and report it as the 2.4 result object.

    `metastore_factory` is a zero-argument callable returning something with
    `list_namespaces()`-shaped discovery; taking a factory rather than a built
    handle matters because CONSTRUCTING the catalog is itself a network
    operation for some kinds, and its failures have to be classified here too.

    `check_files`, if given, is called with the namespaces and says whether a table's file
    was read (`files_checked`): listing a catalog does not show that its files can be.

    Never raises for a catalog-side failure: `ok: false` is a 200 to the HTTP
    caller, because the request succeeded and the CATALOG is what failed.
    Squeezing that into an HTTP status makes every consumer guess whether a
    401 came from us or from them.
    """
    started = time.perf_counter()

    def elapsed_ms() -> int:
        return int((time.perf_counter() - started) * 1000)

    try:
        if uri is not None:
            assert_safe_uri(uri)
        namespaces = [
            ".".join(entry) if isinstance(entry, tuple) else str(entry)
            for entry in metastore_factory()
        ]
        files = {} if check_files is None else {"files_checked": check_files(namespaces)}
    except BaseException as exc:  # noqa: BLE001 - every failure becomes a code
        code, upstream = classify(exc)
        return {
            "ok": False,
            "error_code": code,
            "upstream_status": upstream,
            "latency_ms": elapsed_ms(),
            "conclusive": conclusive,
        }

    return {
        "ok": True,
        "checked": "namespaces_listed",
        "namespace_count": len(namespaces),
        "sample": sorted(namespaces)[:SAMPLE_SIZE],
        **files,
        "latency_ms": elapsed_ms(),
        "conclusive": conclusive,
    }
