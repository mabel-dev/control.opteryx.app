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
boundaries `require_bearer_token` reaches for -- `load_public_keys` (Secret
Manager) and `get_config` (platform config) -- are patched at the `app.auth.deps`
namespace. Nothing here touches GCP, authenticate.opteryx, or the network.
"""

import asyncio
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
import jwt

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

    `load_public_keys` is patched rather than `get_secret_backend` so the test
    never constructs a Secret Manager client at all.
    """
    private_pem, public_pem = keypair

    config = {"AUTH_URL": ISSUER, "JWT_ISSUER": ISSUER, "DATA_AUDIENCE": AUDIENCE}
    monkeypatch.setattr(deps, "get_config", lambda key, default=None: config.get(key, default))
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [public_pem])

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
        return jwt.encode(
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
    """`alg: none` -- the classic JWT downgrade, assembled by hand, which is
    what an attacker would do anyway."""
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

    Both this and `alg: none` once escaped python-jose's `except JWTError` as
    a 500 on any authenticated route. A 401 and a 500 are not
    interchangeable: one is a boundary result, the other is an
    unauthenticated error surface.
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


@pytest.mark.parametrize("encoding", ["PEM", "DER"])
def test_a_token_hmac_signed_with_our_public_key_is_401(signing, keypair, monkeypatch, encoding):
    """GHSA-3qf3-8w2g-rqmx, the real attack rather than a junk signature: the
    public key is public, so sign `alg: HS256` with it as the HMAC secret.
    python-jose 3.5.0 accepted that whenever the key was DER and the verifier
    took `alg` from the token. Control pins RS256, so the token's `alg` never
    picks the algorithm - whatever form the key is stored in."""
    import base64
    import hashlib
    import hmac
    import json

    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    _, public_pem = keypair
    key = public_pem.encode()
    if encoding == "DER":
        key = load_pem_public_key(key).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [key])

    def _b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")

    now = int(time.time())
    signing_input = (
        _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": KID}).encode())
        + b"."
        + _b64(json.dumps({"sub": "bastian", "iss": ISSUER, "aud": AUDIENCE, "exp": now + 3600}).encode())
    )
    signature = _b64(hmac.new(key, signing_input, hashlib.sha256).digest())
    _expect_401((signing_input + b"." + signature).decode())


def test_only_rs256_is_accepted():
    assert deps.ALLOWED_ALGORITHMS == ["RS256"]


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
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [])
    exc = _expect_401(signing())
    assert exc.detail == "Token verification failed: no public key"


def test_a_raising_secret_store_is_401_not_a_bypass(signing, monkeypatch):
    def _boom(kid):
        raise RuntimeError("secret manager unavailable")

    monkeypatch.setattr(deps, "load_public_keys", _boom)
    _expect_401(signing())


def test_the_kid_from_the_token_header_is_what_is_looked_up(signing, monkeypatch):
    """Key selection follows the token's own `kid`.

    Recorded so a change to "just try every key we hold" -- which would let a
    retired or compromised key keep verifying tokens -- is a visible change.
    """
    asked = []
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: asked.append(kid) or [])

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
LEGACY = "sudo-password"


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
    assert NEW != LEGACY


def test_the_notification_token_is_accepted_without_reading_the_admin_secret(monkeypatch):
    get, asked = _secrets({NEW: "n0tify", LEGACY: "s3cret"})
    monkeypatch.setattr(deps, "get_secret_value", get)
    assert deps.require_notification_token(x_admin_token="n0tify") is None
    # A producer on the new secret never causes this service to touch the old one.
    assert asked == [NEW]


def test_the_platform_admin_secret_is_refused(monkeypatch):
    """The migration is over: a producer still sending `sudo-password` is
    refused, and this service no longer even reads it."""
    get, asked = _secrets({NEW: "n0tify", LEGACY: "s3cret"})
    monkeypatch.setattr(deps, "get_secret_value", get)
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(x_admin_token="s3cret")
    assert exc.value.status_code == 403
    assert asked == [NEW]


@pytest.mark.parametrize("values", [{}, {LEGACY: "s3cret"}, {NEW: "", LEGACY: "s3cret"}])
def test_everything_is_refused_when_the_notification_secret_cannot_be_read(monkeypatch, values):
    """A control that was never granted the secret fails loudly."""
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


# --------------------------------------------------------------------------
# Producers by Google identity (SEC-06 CTRL-7)
# --------------------------------------------------------------------------

PRODUCER_SUB = "104857600000000000001"
OTHER_SUB = "104857600000000000002"
PRODUCER_EMAIL = "opteryx-worker@mabeldev.iam.gserviceaccount.com"


@pytest.fixture
def oidc(monkeypatch):
    """Patch config and the Google verifier; hand back what they recorded.

    `verify_google_identity` is the network boundary (Google's certificates),
    so it is replaced with a double that accepts the token `good-<sub>` and
    raises for anything else, as google-auth does for a bad signature, a wrong
    audience or an expired token.
    """
    config = {deps.PRODUCER_SUBS_KEY: PRODUCER_SUB}
    monkeypatch.setattr(deps, "get_config", lambda key, default=None: config.get(key, default))
    verified = []

    def _verify(token, audience):
        verified.append((token, audience))
        if not token.startswith("good-"):
            raise ValueError("Could not verify token signature.")
        sub = token[len("good-") :]
        return {"sub": sub, "email": PRODUCER_EMAIL, "email_verified": True}

    monkeypatch.setattr(deps, "verify_google_identity", _verify)
    get, asked = _secrets({NEW: "n0tify", LEGACY: "s3cret"})
    monkeypatch.setattr(deps, "get_secret_value", get)
    logged = []
    for level in ("info", "warning", "error"):
        monkeypatch.setattr(
            deps.logger, level, lambda msg, *a, _l=level, **k: logged.append((_l, msg))
        )
    return {"config": config, "verified": verified, "asked": asked, "logged": logged}


def test_an_allow_listed_producer_is_accepted_without_reading_any_secret(oidc):
    assert deps.require_notification_token(authorization=f"Bearer good-{PRODUCER_SUB}") is None
    assert oidc["asked"] == []
    # Verified for this route's own audience, not some other service's.
    assert oidc["verified"] == [(f"good-{PRODUCER_SUB}", deps.DEFAULT_OIDC_AUDIENCE)]
    assert deps.DEFAULT_OIDC_AUDIENCE == "https://control.opteryx.app/v1/internal/notifications"


def test_the_accepted_path_is_logged_so_the_shared_token_retirement_can_be_proven(oidc):
    deps.require_notification_token(authorization=f"Bearer good-{PRODUCER_SUB}")
    deps.require_notification_token(x_admin_token="n0tify", user_agent="opteryx-catalog/1.0")
    accepted = [msg for _, msg in oidc["logged"] if "notifications.producer_auth" in msg]
    assert len(accepted) == 2
    assert "path=oidc" in accepted[0] and f"sub={PRODUCER_SUB}" in accepted[0]
    assert "path=shared_token" in accepted[1] and "opteryx-catalog/1.0" in accepted[1]
    # The secret's value is never logged.
    assert not any("n0tify" in msg for _, msg in oidc["logged"])


def test_the_audience_can_be_configured(oidc):
    oidc["config"][deps.OIDC_AUDIENCE_KEY] = "https://control.example/v1/internal/notifications"
    deps.require_notification_token(authorization=f"Bearer good-{PRODUCER_SUB}")
    assert oidc["verified"][0][1] == "https://control.example/v1/internal/notifications"


def test_a_verified_google_identity_not_on_the_allow_list_is_403(oidc):
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization=f"Bearer good-{OTHER_SUB}")
    assert exc.value.status_code == 403
    assert oidc["asked"] == []


def test_the_allow_list_matches_on_sub_never_on_email(oidc):
    """An email is recycled with its name; a `sub` is not. A list holding the
    email must not let that email's token in."""
    oidc["config"][deps.PRODUCER_SUBS_KEY] = PRODUCER_EMAIL
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization=f"Bearer good-{PRODUCER_SUB}")
    assert exc.value.status_code == 403
    assert any(
        level == "error" and "notifications.producer_subs_invalid_entry" in msg
        for level, msg in oidc["logged"]
    )


def test_the_allow_list_is_comma_separated(oidc):
    oidc["config"][deps.PRODUCER_SUBS_KEY] = f" {OTHER_SUB} , {PRODUCER_SUB},"
    assert deps.require_notification_token(authorization=f"Bearer good-{PRODUCER_SUB}") is None
    assert deps.require_notification_token(authorization=f"Bearer good-{OTHER_SUB}") is None


@pytest.mark.parametrize("bad", ["Bearer forged", "Bearer good-", "bearer not-a-jwt"])
def test_a_token_google_does_not_vouch_for_is_401(oidc, bad):
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization=bad)
    assert exc.value.status_code in (401, 403)
    assert oidc["asked"] == []


def test_a_forged_token_is_401(oidc):
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization="Bearer forged")
    assert exc.value.status_code == 401


@pytest.mark.parametrize("configured", ["", None, " , "])
def test_with_no_producers_configured_the_token_is_not_even_verified(oidc, configured):
    oidc["config"][deps.PRODUCER_SUBS_KEY] = configured
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization=f"Bearer good-{PRODUCER_SUB}")
    assert exc.value.status_code == 403
    assert oidc["verified"] == []


@pytest.mark.parametrize("authorization", ["Basic abc", "Bearer ", "Bearer", ""])
def test_a_header_that_is_not_a_bearer_is_ignored_and_the_secret_decides(oidc, authorization):
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization=authorization)
    assert exc.value.status_code == 403
    assert oidc["verified"] == []
    assert deps.require_notification_token(x_admin_token="n0tify", authorization=authorization) is None


def test_a_refused_bearer_falls_back_to_the_shared_token_and_says_so(oidc):
    """Dual-accept only: a producer that ships OIDC before its `sub` is
    allow-listed keeps working on the secret it also sends, and the log says
    its bearer was refused. Accepting here costs nothing: the secret alone
    would have been accepted anyway."""
    assert (
        deps.require_notification_token(
            authorization=f"Bearer good-{OTHER_SUB}",
            x_admin_token="n0tify",
            user_agent="opteryx-catalog/1.0",
        )
        is None
    )
    messages = [msg for _, msg in oidc["logged"]]
    assert any("notifications.oidc_fallback" in m for m in messages)
    assert any("path=shared_token" in m for m in messages)


def test_a_refused_bearer_with_a_wrong_shared_token_is_refused(oidc):
    with pytest.raises(HTTPException) as exc:
        deps.require_notification_token(authorization="Bearer forged", x_admin_token="wrong")
    assert exc.value.status_code == 403


def test_a_good_bearer_wins_over_a_wrong_shared_token(oidc):
    """Judged on the bearer first: a producer sending both is accepted on its
    identity, and the shared token is not even read."""
    assert (
        deps.require_notification_token(
            authorization=f"Bearer good-{PRODUCER_SUB}", x_admin_token="stale"
        )
        is None
    )
    assert oidc["asked"] == []
