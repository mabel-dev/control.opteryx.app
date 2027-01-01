"""`app.catalog_probe`: the SSRF guard and the closed error-code set.

WORKSPACE-CATALOG-DESIGN.md 2.4.1. The connection-test endpoints make control
open an outbound connection to an address a user typed, which is the classic
SSRF shape plus a credential oracle. These are the rules that stand between
that and the metadata server, so they are tested directly rather than only
through the routes.
"""

import socket

import pytest

from app import catalog_probe as probe_module
from app.catalog_probe import BlockedHost
from app.catalog_probe import UnsafeScheme
from app.catalog_probe import assert_safe_uri
from app.catalog_probe import classify
from app.catalog_probe import probe


@pytest.fixture
def resolves(monkeypatch):
    """Pin DNS: these tests are about the RULES, not about the internet."""

    def _set(mapping):
        def _getaddrinfo(host, *args, **kwargs):
            if host not in mapping:
                raise socket.gaierror(-2, "Name or service not known")
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 0))
                for address in mapping[host]
            ]

        monkeypatch.setattr(probe_module.socket, "getaddrinfo", _getaddrinfo)

    return _set


# --- scheme -----------------------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "http://catalog.example/iceberg",
        "file:///etc/passwd",
        "gopher://catalog.example",
        "ftp://catalog.example",
        "//catalog.example/iceberg",
        "",
    ],
)
def test_only_https_is_allowed(uri, resolves):
    resolves({"catalog.example": ["93.184.216.34"]})
    with pytest.raises(UnsafeScheme):
        assert_safe_uri(uri)


def test_a_public_https_host_is_allowed(resolves):
    resolves({"catalog.example": ["93.184.216.34"]})
    assert_safe_uri("https://catalog.example/iceberg/v1")


# --- addresses --------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",  # loopback
        "169.254.169.254",  # the metadata server - the one that matters most
        "10.1.2.3",  # RFC1918
        "172.16.0.9",
        "192.168.1.1",
        "0.0.0.0",  # unspecified
        "224.0.0.1",  # multicast
        "::1",  # loopback, v6
        "fe80::1",  # link-local, v6
        "fd00::1",  # unique local, v6
    ],
)
def test_private_and_special_addresses_are_refused(address, resolves):
    resolves({"catalog.internal": [address]})
    with pytest.raises(BlockedHost):
        assert_safe_uri("https://catalog.internal/iceberg")


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.0.0.5"])
def test_a_bare_ip_literal_is_refused_without_dns(address, monkeypatch):
    def _explode(*args, **kwargs):  # pragma: no cover - must never be reached
        raise AssertionError("a literal address must not be resolved")

    monkeypatch.setattr(probe_module.socket, "getaddrinfo", _explode)
    with pytest.raises(BlockedHost):
        assert_safe_uri(f"https://{address}/iceberg")


def test_every_resolved_address_must_be_public(resolves):
    """One public answer does not make a host safe.

    A name that resolves to both a public and a private address is refused:
    getaddrinfo order is not a promise about which one a client will connect
    to, so accepting the first would be a coin toss on reaching the VPC.
    """
    resolves({"split.example": ["93.184.216.34", "10.0.0.5"]})
    with pytest.raises(BlockedHost):
        assert_safe_uri("https://split.example/iceberg")


def test_a_host_that_does_not_resolve_is_a_lookup_error(resolves):
    resolves({})
    with pytest.raises(LookupError):
        assert_safe_uri("https://nowhere.invalid/iceberg")


def test_a_uri_with_no_host_is_refused(resolves):
    resolves({})
    with pytest.raises(BlockedHost):
        assert_safe_uri("https:///iceberg")


def test_the_refusal_never_names_the_resolved_address(resolves):
    resolves({"catalog.internal": ["169.254.169.254"]})
    with pytest.raises(BlockedHost) as caught:
        assert_safe_uri("https://catalog.internal/iceberg")
    assert "169.254" not in str(caught.value)


# --- classification ---------------------------------------------------------


class _WithStatus(Exception):
    def __init__(self, status_code):
        self.status_code = status_code
        super().__init__("upstream said no")


@pytest.mark.parametrize(
    "exc, expected",
    [
        (UnsafeScheme("nope"), "blocked_host"),
        (BlockedHost("nope"), "blocked_host"),
        (LookupError("host"), "dns_failure"),
        (TimeoutError("slow"), "timeout"),
        (_WithStatus(401), "auth_failed"),
        (_WithStatus(403), "auth_failed"),
        (_WithStatus(404), "not_found"),
        (Exception("SSL: CERTIFICATE_VERIFY_FAILED"), "tls_failure"),
        (Exception("Connection refused"), "unreachable"),
        (Exception("read timed out"), "timeout"),
        (NotImplementedError("no such catalog type"), "unsupported"),
        (ValueError("supplied an S3 credential but not its region"), "unsupported"),
        (Exception("something else entirely"), "internal"),
    ],
)
def test_classify_maps_onto_the_closed_set(exc, expected):
    code, _ = classify(exc)
    assert code == expected
    assert code in probe_module.ERROR_CODES


def test_classify_reports_the_upstream_status_as_an_integer():
    code, status_code = classify(_WithStatus(401))
    assert (code, status_code) == ("auth_failed", 401)


# --- the probe result -------------------------------------------------------


def test_a_successful_probe_reports_a_capped_sample(resolves):
    resolves({"catalog.example": ["93.184.216.34"]})
    namespaces = [f"ns{index}" for index in range(12)]
    result = probe(lambda: namespaces, "https://catalog.example", conclusive=True)
    assert result["ok"] is True
    assert result["checked"] == "namespaces_listed"
    assert result["namespace_count"] == 12
    assert len(result["sample"]) == probe_module.SAMPLE_SIZE
    assert isinstance(result["latency_ms"], int)


def test_a_blocked_host_never_reaches_the_catalog(resolves):
    resolves({"catalog.internal": ["169.254.169.254"]})
    reached = []

    result = probe(
        lambda: reached.append(True) or [],
        "https://catalog.internal",
        conclusive=True,
    )
    assert result["ok"] is False
    assert result["error_code"] == "blocked_host"
    assert reached == []  # the guard runs BEFORE anything opens a socket


def test_upstream_text_never_crosses_the_boundary(resolves):
    """A REST catalog can echo a bearer token into its error body."""
    resolves({"catalog.example": ["93.184.216.34"]})

    def _boom():
        raise Exception("401 Unauthorized: token 'SENTINEL-BEARER' is expired")

    result = probe(_boom, "https://catalog.example", conclusive=True)
    assert result["ok"] is False
    assert result["error_code"] == "auth_failed"
    assert "SENTINEL-BEARER" not in str(result)


def test_a_failure_is_a_result_not_an_exception(resolves):
    resolves({"catalog.example": ["93.184.216.34"]})

    def _boom():
        raise Exception("Connection refused")

    result = probe(_boom, "https://catalog.example", conclusive=False)
    assert result["ok"] is False
    assert result["conclusive"] is False


def test_probe_skips_the_guard_when_there_is_no_uri():
    """Not every kind is addressed by a uri; the guard is per-address."""
    result = probe(lambda: ["a"], None, conclusive=True)
    assert result["ok"] is True
