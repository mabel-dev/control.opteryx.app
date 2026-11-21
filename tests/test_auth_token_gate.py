"""The bearer-token gate itself -- `app/auth/deps.py`.

Every other test file in this repo overrides `require_bearer_token` with a
`lambda: claims`, which is the right thing to do when the subject under test is
a route's authorization logic. The side effect is that the *authentication*
gate those overrides stand in for had no test of its own: the whole body of
`require_bearer_token` was unexecuted by the suite. A regression there is not a
403-vs-200 bug in one route, it is an authentication bypass on every route at
once, so it gets its own file where nothing is overridden.

The properties here are the ones billing-test-suite's rows 0a-0c probe live
(`billing-test-plan.md` §"Authentication boundary"), restated hermetically:

    0a  no Authorization header              -> 401
    0b  malformed bearer                     -> 401
    0c  structurally valid JWT, tampered signature -> 401,
        "rejected by signature verification, not merely by claim inspection"

0c is the one that catches a verifier that decodes claims and forgets to check
the signature -- a bug that passes every claim-shaped test ever written.

Hermetic by construction: an RSA keypair is generated in-process, and the two
boundaries `require_bearer_token` reaches for -- `load_public_key` (Secret
Manager) and `get_config` (platform config) -- are patched at the `app.auth.deps`
namespace. Nothing here touches GCP, authenticate.opteryx, or the network.
"""

import asyncio
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from jose import jwt as jose_jwt

from app.auth import deps

ISSUER = "https://authenticate.opteryx.app"
AUDIENCE = "opteryx"
KID = "test-kid"


def _keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return private_pem, public_pem


# One keypair for the module: generating RSA keys is the slowest thing here, and
# the tests that need a *different* key ask for `other_keypair` explicitly.
@pytest.fixture(scope="module")
def keypair():
    return _keypair()


@pytest.fixture(scope="module")
def other_keypair():
    """A second, unrelated keypair -- the "attacker's" key for the forgery test."""
    return _keypair()


@pytest.fixture
def signing(keypair, monkeypatch):
    """Patch the two boundaries and hand back a token minter.

    `load_public_key` is patched rather than `get_secret_backend` so the test
    never constructs a Secret Manager client at all.
    """
    private_pem, public_pem = keypair

    config = {"AUTH_URL": ISSUER, "JWT_ISSUER": ISSUER, "DATA_AUDIENCE": AUDIENCE}
    monkeypatch.setattr(deps, "get_config", lambda key, default=None: config.get(key, default))
    monkeypatch.setattr(deps, "load_public_key", lambda kid: public_pem)

    def mint(*, key=None, kid=KID, algorithm="RS256", **overrides):
        now = int(time.time())
        claims = {
            "sub": "ginny",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "exp": now + 3600,
            "iat": now,
        }
        claims.update(overrides)
        # An override of None means "drop this claim entirely", which is how the
        # missing-exp case is expressed without a second minter.
        claims = {k: v for k, v in claims.items() if v is not None}
        return jose_jwt.encode(
            claims, key or private_pem, algorithm=algorithm, headers={"kid": kid}
        )

    return mint


def _verify(token_or_header, *, raw_header=False):
    """Run the real async dependency to completion.

    `asyncio.run` rather than an async test, so the file needs no
    pytest-asyncio/anyio plugin -- one less thing for CI to have installed
    before the authentication gate is exercised at all.
    """
    header = token_or_header if raw_header else f"Bearer {token_or_header}"
    return asyncio.run(deps.require_bearer_token(authorization=header))


def _expect_401(token_or_header, *, raw_header=False):
    with pytest.raises(HTTPException) as exc:
        _verify(token_or_header, raw_header=raw_header)
    assert exc.value.status_code == 401
    return exc.value


# --------------------------------------------------------------------------
# The happy path, so the negatives below are known to be rejecting for the
# reason under test rather than because nothing could ever pass.
# --------------------------------------------------------------------------


def test_a_properly_signed_token_is_accepted(signing):
    claims = _verify(signing())
    assert claims["sub"] == "ginny"
    assert claims["token_type"] == "user"


# --------------------------------------------------------------------------
# 0a / 0b -- the header itself
# --------------------------------------------------------------------------


def test_no_authorization_header_is_401(signing):
    exc = _expect_401(None, raw_header=True)
    assert exc.detail == "Missing bearer token"


@pytest.mark.parametrize(
    "header",
    [
        "",
        "token-with-no-scheme",
        "Basic dXNlcjpwYXNz",  # a real scheme, just not ours
        "Bearer",  # scheme with no token
    ],
)
def test_a_header_that_is_not_a_bearer_token_is_401(signing, header):
    _expect_401(header, raw_header=True)


def test_the_bearer_scheme_is_matched_case_insensitively(signing):
    """RFC 7235 makes the scheme case-insensitive, and `deps` lowercases before
    comparing. Asserted so a tightening to `startswith("Bearer ")` -- which
    would 401 real clients -- is a visible change rather than a silent one."""
    claims = _verify(f"bearer {signing()}", raw_header=True)
    assert claims["sub"] == "ginny"


@pytest.mark.parametrize("token", ["not-a-jwt", "a.b", "...", "eyJhbGciOiJSUzI1NiJ9"])
def test_a_malformed_token_is_401_not_500(signing, token):
    """Garbage must land as an authentication failure. A 500 here would mean an
    unauthenticated caller can force an error path with a crafted header."""
    _expect_401(token)


# --------------------------------------------------------------------------
# 0c -- THE signature property
# --------------------------------------------------------------------------


def test_a_token_signed_by_the_wrong_key_is_401(signing, other_keypair):
    """A token whose claims are all correct but whose signature was made with a
    key the service does not trust.

    This is the forgery case: every claim inspected before the signature check
    (`iss`, `aud`) passes, so a verifier that stopped at claim inspection would
    accept it. Rejecting it is the property that makes the JWT a credential
    rather than a self-asserted set of fields.
    """
    attacker_private, _ = other_keypair
    _expect_401(signing(key=attacker_private))


def test_a_token_with_a_tampered_payload_is_401(signing):
    """Re-encode the payload of a legitimately signed token with an escalated
    `sub`, keeping the original header and signature -- billing-test-suite row
    0c's "structurally valid JWT with tampered signature"."""
    import base64
    import json

    header_b64, payload_b64, signature_b64 = signing().split(".")
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
    payload["sub"] = "bastian"  # the most privileged identity in the fleet
    forged_payload = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()

    _expect_401(f"{header_b64}.{forged_payload}.{signature_b64}")


def test_an_unsigned_token_is_401(signing):
    """`alg: none` -- the classic JWT downgrade. python-jose refuses to *encode*
    one, so the token is assembled by hand, which is what an attacker would do
    anyway."""
    import base64
    import json

    def _b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    now = int(time.time())
    token = (
        _b64({"alg": "none", "typ": "JWT", "kid": KID})
        + "."
        + _b64({"sub": "bastian", "iss": ISSUER, "aud": AUDIENCE, "exp": now + 3600})
        + "."
    )
    _expect_401(token)


def test_an_rsa_public_key_is_never_accepted_as_an_hmac_secret(signing):
    """`alg: HS256` against an RSA verification key -- the other half of the
    algorithm-confusion family.

    Both this and `alg: none` used to escape as `JWKError`, which is a SIBLING
    of `JWTError` under `JOSEError` in python-jose, not a subclass -- so the
    `except JWTError` around the decode did not catch it and any anonymous
    caller could turn a crafted `alg` header into a 500 on any authenticated
    route. The token was refused either way, so this was never a bypass, but a
    401 and a 500 are not interchangeable: one is a boundary result, the other
    is an unauthenticated error surface.
    """
    import base64
    import json

    def _b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    now = int(time.time())
    token = (
        _b64({"alg": "HS256", "typ": "JWT", "kid": KID})
        + "."
        + _b64({"sub": "bastian", "iss": ISSUER, "aud": AUDIENCE, "exp": now + 3600})
        + ".c2lnbmF0dXJl"
    )
    _expect_401(token)


# --------------------------------------------------------------------------
# Claim checks
# --------------------------------------------------------------------------


def test_a_token_from_another_issuer_is_401(signing):
    exc = _expect_401(signing(iss="https://evil.example.com"))
    assert exc.detail == "Invalid token issuer"


def test_a_token_for_another_audience_is_401(signing):
    """A token minted for a different service in the fleet must not be
    replayable against this one."""
    exc = _expect_401(signing(aud="some-other-service"))
    assert exc.detail == "Invalid token audience"


def test_an_expired_token_is_401(signing):
    now = int(time.time())
    _expect_401(signing(exp=now - 60, iat=now - 3600))


def test_a_token_with_no_expiry_is_401(signing):
    """`options={"require_exp": True}` -- a token that never expires is not an
    acceptable credential even if it is otherwise perfectly signed."""
    _expect_401(signing(exp=None))


def test_a_token_not_yet_valid_is_401(signing):
    _expect_401(signing(nbf=int(time.time()) + 3600))


# --------------------------------------------------------------------------
# Failing closed when the key cannot be fetched
# --------------------------------------------------------------------------


def test_no_public_key_available_is_401_not_a_bypass(signing, monkeypatch):
    """Secret Manager unreachable, or no key for this `kid`.

    The dangerous failure mode is treating "cannot verify" as "verified": the
    route must refuse. Asserted separately from the malformed-token cases
    because it is reached by a *valid* token and is the branch a caching or
    key-rotation change is most likely to disturb.
    """
    monkeypatch.setattr(deps, "load_public_key", lambda kid: None)
    exc = _expect_401(signing())
    assert exc.detail == "Token verification failed: no public key"


def test_a_raising_secret_store_is_401_not_a_bypass(signing, monkeypatch):
    def _boom(kid):
        raise RuntimeError("secret manager unavailable")

    monkeypatch.setattr(deps, "load_public_key", _boom)
    _expect_401(signing())


def test_the_kid_from_the_token_header_is_what_is_looked_up(signing, monkeypatch):
    """Key selection follows the token's own `kid`.

    Recorded so a change to "just try every key we hold" -- which would let a
    retired or compromised key keep verifying tokens -- is a visible change.
    """
    asked = []
    monkeypatch.setattr(deps, "load_public_key", lambda kid: asked.append(kid) or None)

    _expect_401(signing(kid="rotated-key-7"))

    assert asked == ["rotated-key-7"]


# --------------------------------------------------------------------------
# `extract_identity_and_scopes_from_claims` -- who the token says you are
# --------------------------------------------------------------------------


def test_identity_prefers_sub_over_email_and_username():
    """Preference order is load-bearing: billing member documents are keyed on
    the bare `sub` (`ginny`, not an address), so a change that starts preferring
    `email` would look up member rows that do not exist and deny every caller --
    or, worse, match a different row."""
    identity, _ = deps.extract_identity_and_scopes_from_claims(
        {"sub": "ginny", "email": "someone-else@example.invalid", "preferred_username": "third"}
    )
    assert identity == "ginny"


def test_identity_falls_back_to_email_then_preferred_username():
    assert deps.extract_identity_and_scopes_from_claims(
        {"email": "ginny@example.invalid", "preferred_username": "third"}
    )[0] == "ginny@example.invalid"
    assert deps.extract_identity_and_scopes_from_claims({"preferred_username": "third"})[0] == "third"


def test_claims_with_no_usable_identity_are_401():
    """An anonymous-but-validly-signed token must not resolve to an empty
    identity, which would otherwise be compared against member rows as ""."""
    with pytest.raises(HTTPException) as exc:
        deps.extract_identity_and_scopes_from_claims({"iss": ISSUER, "aud": AUDIENCE})
    assert exc.value.status_code == 401


@pytest.mark.parametrize("empty", ["", None])
def test_a_falsy_subject_is_401(empty):
    with pytest.raises(HTTPException) as exc:
        deps.extract_identity_and_scopes_from_claims({"sub": empty})
    assert exc.value.status_code == 401


@pytest.mark.parametrize(
    "claims,expected",
    [
        ({"sub": "g", "scope": "read write"}, ["read", "write"]),
        ({"sub": "g", "scope": ["read", "write"]}, ["read", "write"]),
        ({"sub": "g", "scp": ["read"]}, ["read"]),
        ({"sub": "g", "scopes": ["read"]}, ["read"]),
        ({"sub": "g"}, []),
        ({"sub": "g", "scope": ""}, []),
        ({"sub": "g", "scope": "   "}, []),
        ({"sub": "g", "scope": 42}, []),  # a non-string, non-list claim is not scopes
    ],
)
def test_scopes_are_read_from_every_issuer_shape(claims, expected):
    assert deps.extract_identity_and_scopes_from_claims(claims)[1] == expected


# --------------------------------------------------------------------------
# `require_notification_token` -- the producers' service-to-service secret
# --------------------------------------------------------------------------

NEW = deps.NOTIFICATIONS_TOKEN_SECRET
LEGACY = deps.LEGACY_ADMIN_SECRET


def _secrets(values):
    """A `get_secret_value` double that serves `values` by secret name and
    records every name asked for. A name not in `values` is unreadable."""
    asked = []

    def _get(name):
        asked.append(name)
        return values.get(name)

    return _get, asked


def test_the_notification_secret_is_not_the_platform_admin_secret():
    """The whole reason this gate exists. If the two names were ever made
    equal again, every producer would once more hold the secret that resets
    any client's credentials in authenticate.opteryx."""
    assert NEW == "notifications-producer-token"
    assert LEGACY == "sudo-password"
    assert NEW != LEGACY


def test_the_notification_token_is_accepted_without_reading_the_admin_secret(monkeypatch):
    get, asked = _secrets({NEW: "n0tify", LEGACY: "s3cret"})
    monkeypatch.setattr(deps, "get_secret_value", get)
    assert deps.require_notification_token(x_admin_token="n0tify") is None
    # A producer on the new secret never causes this service to touch the old one.
    assert asked == [NEW]


def test_the_legacy_admin_secret_is_accepted_during_the_migration_and_logged(monkeypatch):
    get, asked = _secrets({NEW: "n0tify", LEGACY: "s3cret"})
    monkeypatch.setattr(deps, "get_secret_value", get)
    logged = []
    monkeypatch.setattr(deps.logger, "warning", lambda msg, *a, **k: logged.append(msg))

    assert (
        deps.require_notification_token(x_admin_token="s3cret", user_agent="python-requests/2.32")
        is None
    )
    assert asked == [NEW, LEGACY]
    # The runbook's cut-over check searches for this event; the user agent is
    # what names the producer still on the old secret.
    assert len(logged) == 1
    assert "notifications.legacy_admin_token" in logged[0]
    assert "python-requests/2.32" in logged[0]
    # The value itself is never logged.
    assert "s3cret" not in logged[0]


@pytest.mark.parametrize("values", [{}, {LEGACY: "s3cret"}, {NEW: "", LEGACY: "s3cret"}])
def test_everything_is_refused_when_the_notification_secret_cannot_be_read(monkeypatch, values):
    """Including the legacy secret: a control that was never granted the new
    secret must fail loudly, not run the whole migration on the old one."""
    get, asked = _secrets(values)
    monkeypatch.setattr(deps, "get_secret_value", get)
    logged = []
    monkeypatch.setattr(deps.logger, "error", lambda msg, *a, **k: logged.append(msg))

    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(x_admin_token="s3cret")
    assert exc.value.status_code == 403
    assert asked == [NEW]
    assert len(logged) == 1 and "notifications.token_secret_unreadable" in logged[0]


def test_a_secret_store_that_raises_is_refused(monkeypatch):
    """"Refuses rather than permits": the failure mode this forbids is a
    deployment with no Secret Manager access treating every caller as a
    producer, which would open `POST /v1/internal/notifications` to the world."""

    def _boom(name):
        raise RuntimeError("secret manager unavailable")

    monkeypatch.setattr(deps, "get_secret_value", _boom)
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(x_admin_token="anything")
    assert exc.value.status_code == 403


@pytest.mark.parametrize("supplied", [None, ""])
def test_a_request_without_a_token_reads_no_secret(monkeypatch, supplied):
    """SEC-06 CTRL-7: an anonymous request must not cost a Secret Manager access."""
    get, asked = _secrets({NEW: "n0tify", LEGACY: "s3cret"})
    monkeypatch.setattr(deps, "get_secret_value", get)
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(x_admin_token=supplied)
    assert exc.value.status_code == 403
    assert asked == []


def test_an_empty_legacy_secret_does_not_match_an_empty_token(monkeypatch):
    """An empty secret must not become an empty-string password that a caller
    can match by sending nothing."""
    monkeypatch.setattr(deps, "get_secret_value", _secrets({NEW: "n0tify", LEGACY: ""})[0])
    for supplied in (None, ""):
        with pytest.raises(HTTPException) as exc:
            deps.require_notification_token(x_admin_token=supplied)
        assert exc.value.status_code == 403


@pytest.mark.parametrize(
    "supplied", [None, "", "wrong", NEW, LEGACY, "n0tify-extra", "s3cret-extra", "n0tif"]
)
def test_a_wrong_or_missing_token_is_403(monkeypatch, supplied):
    monkeypatch.setattr(deps, "get_secret_value", _secrets({NEW: "n0tify", LEGACY: "s3cret"})[0])
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(x_admin_token=supplied)
    assert exc.value.status_code == 403
