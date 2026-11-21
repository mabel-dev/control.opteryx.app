"""Authentication dependencies for the billing service."""

import hmac
from typing import Any
from typing import Dict
from typing import Optional

import requests
from fastapi import Header
from fastapi import HTTPException
from fastapi import status
from jose import jwt as jose_jwt

# `JOSEError`, not `JWTError`. python-jose's hierarchy is flat: `JWTError`,
# `JWKError` and `JWSError` are all siblings under `JOSEError`, so catching
# only `JWTError` let a malformed *key or signature* escape as an unhandled
# exception -- a 500 on an authenticated route, reachable by any anonymous
# caller with a crafted `alg` header (`alg: none`, or `HS256` against the RSA
# public key). The token was still refused either way; the bug was the status
# code and the unauthenticated error surface, not a bypass.
from jose.exceptions import JOSEError

from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.secret_store import get_secret_value
from app.secret_store import load_public_key

logger = get_logger()


def _fetch_jwks(auth_url: str, timeout: float = 2.0):
    """Fetch JWKS from the auth server using optional discovery.
    Falls back to `/.well-known/jwks.json`. Returns dict or None.
    """
    try:
        discovery = requests.get(
            f"{auth_url.rstrip('/')}/.well-known/openid-configuration", timeout=timeout
        )
        if discovery.status_code == 200:
            jwks_uri = discovery.json().get("jwks_uri")
            if jwks_uri:
                r = requests.get(jwks_uri, timeout=timeout)
                if r.status_code == 200:
                    return r.json()
    except requests.RequestException:
        pass
    try:
        r = requests.get(f"{auth_url.rstrip('/')}/.well-known/jwks.json", timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except requests.RequestException:
        pass
    return None


async def require_bearer_token(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    """Require and verify a bearer JWT.

    This function verifies the JWT's signature, ensures the token is within its
    validity window and checks the `iss` claim against a configured authority.

    Returns the decoded claims on success, with 'token_type' field set to "user".
    """
    if not (authorization and authorization.lower().startswith("bearer ")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1]

    # Resolve expected values from environment
    auth_url = get_config("AUTH_URL", "https://authenticate.opteryx.app")
    issuer = get_config("JWT_ISSUER", auth_url)
    audience = get_config("DATA_AUDIENCE", "opteryx")

    try:
        headers = jose_jwt.get_unverified_header(token)
    except JOSEError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token header"
        ) from exc
    alg = headers.get("alg")
    kid = headers.get("kid")

    # Check issuer/audience in the token claims (unverified) first
    try:
        claims_unverified = jose_jwt.get_unverified_claims(token)
    except JOSEError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token claims"
        ) from exc

    iss = claims_unverified.get("iss")
    aud = claims_unverified.get("aud")
    if iss != issuer:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token issuer")
    if aud != audience:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token audience"
        )

    # fetching the public key via the secret store
    try:
        pub_key = load_public_key(kid)
    except RuntimeError as exc:
        logger.debug(f"load_public_key raised: {exc}")
        pub_key = None

    options = {"require_exp": True, "require_iss": True, "verify_nbf": True, "verify_iat": True}

    # If we got a public key from the secret store, use it directly
    if pub_key:
        try:
            claims = jose_jwt.decode(
                token,
                pub_key,
                algorithms=[alg] if alg else None,
                options=options,
                issuer=issuer,
                audience=audience,
            )
            # Add token_type to indicate this is a user token
            claims["token_type"] = "user"
            return claims
        except JOSEError as exc:
            logger.info(f"Token verification failed with secret store key: {exc}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail="Token verification failed: no public key"
    )


def extract_identity_and_scopes_from_claims(claims: Dict[str, Any]) -> tuple[str, list[str]]:
    """Extract a user identity and a list of scopes from JWT claims.

    Identity preference order:
    1. sub
    2. email
    3. preferred_username

    Scopes can be provided in several forms depending on the issuer:
    - 'scope' claim as a space-separated string
    - 'scope' claim as a list
    - 'scp' claim as a list (OIDC style)
    - 'scopes' claim as a list

    Returns a tuple ``(identity, scopes_list)``.
    Raises ``HTTPException(401)`` when a usable identity cannot be found.
    """
    # Extract identity
    identity = claims.get("sub") or claims.get("email") or claims.get("preferred_username")
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token subject"
        )

    # Extract scopes
    scopes_val = claims.get("scope") or claims.get("scp") or claims.get("scopes")
    scopes: list[str] = []
    if isinstance(scopes_val, str):
        # 'scope' may be a space-delimited string
        scopes = [s for s in scopes_val.split() if s]
    elif isinstance(scopes_val, (list, tuple)):
        scopes = [str(s) for s in scopes_val]
    else:
        scopes = []

    return identity, scopes


# The secret a notification PRODUCER holds (worker, jobs, upload, dispatch,
# agent, xb500). It opens `POST /v1/internal/notifications` and nothing else:
# no other route in this service and no route in any other service reads it.
# That is the point of it. Producers run code we do not fully control (the
# worker runs customer SQL), so what they hold must be worth no more than a
# bell.
NOTIFICATIONS_TOKEN_SECRET = "notifications-producer-token"

# MIGRATION ONLY (SEC-02, 2026-11-21). Producers used to send the platform-wide
# break-glass secret, the one authenticate.opteryx's admin routes check (reset
# any client's secret, mint any client's credentials). It is still accepted
# here until every producer has moved, and each use is logged as
# `notifications.legacy_admin_token` so the cut-over can be proven from the logs
# rather than assumed. Removing this constant and the branch that reads it is a
# step in opteryx-infrastructure/docs/sec-02/notifications-token-runbook.md;
# `sudo-password` is rotated only after that.
LEGACY_ADMIN_SECRET = "sudo-password"


def _read_secret(secret_name: str) -> Optional[str]:
    try:
        return get_secret_value(secret_name) or None
    except Exception:
        return None


def require_notification_token(
    x_admin_token: Optional[str] = Header(None),
    user_agent: Optional[str] = Header(None),
) -> None:
    """Require the notification producers' shared secret.

    Used by the notification writer, which no human calls: a producer is
    `jobs` finishing a query or `upload` finishing an import, neither of which
    holds a user JWT at the moment it has something to say. That is why this
    route does not simply forward the caller's token the way the service
    account routes do - there is no caller to forward.

    The header keeps its old name, `X-Admin-Token`, so a producer moves by
    changing which secret it sends and nothing else.

    A deployment that cannot read `NOTIFICATIONS_TOKEN_SECRET` refuses every
    caller, the legacy one included: the migration must not quietly run on
    the old secret because the new one was never granted.
    """
    # Checked before any secret is read, so a request with no token costs no
    # Secret Manager access (SEC-06 CTRL-7).
    if not x_admin_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="invalid notification token"
        )
    expected = _read_secret(NOTIFICATIONS_TOKEN_SECRET)
    if not expected:
        logger.error(
            f"notifications.token_secret_unreadable - secret={NOTIFICATIONS_TOKEN_SECRET}; "
            "every notification write is refused until this service can read it"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="notifications not permitted"
        )
    if hmac.compare_digest(str(x_admin_token), str(expected)):
        return

    legacy = _read_secret(LEGACY_ADMIN_SECRET)
    if legacy and hmac.compare_digest(str(x_admin_token), str(legacy)):
        # Named so the runbook's log query finds every producer still on it.
        # The user agent is the only thing that says WHICH producer: the
        # catalog library sends its own, the worker's direct call sends
        # python-requests'.
        logger.warning(
            f"notifications.legacy_admin_token - a producer sent {LEGACY_ADMIN_SECRET} "
            f"instead of {NOTIFICATIONS_TOKEN_SECRET}; user_agent={user_agent!r}"
        )
        return

    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="invalid notification token")
