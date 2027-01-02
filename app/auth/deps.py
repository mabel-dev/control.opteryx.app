"""Authentication dependencies for the billing service."""

import hmac
from typing import Any
from typing import Dict
from typing import Optional

import requests
from fastapi import Header
from fastapi import HTTPException
from fastapi import status
import jwt

# PyJWT, not python-jose: python-jose let a caller who picked `alg: HS256`
# sign with our *public* key as the HMAC secret whenever that key was DER
# (GHSA-3qf3-8w2g-rqmx), and has no fixed release. authenticate.opteryx moved
# to PyJWT for the same reason.
#
# Every refusal - bad signature, wrong algorithm, malformed key or token -
# must be a 401, never an unhandled 500 reachable by anonymous callers.
# `PyJWTError` is the base of all of PyJWT's; `ValueError` covers a key the
# crypto backend itself cannot parse.
TOKEN_ERRORS = (jwt.PyJWTError, ValueError)

# The only algorithm authenticate.opteryx signs with (app/core.py there).
# Never the token's own `alg` header: that is how the caller chooses HS256.
ALLOWED_ALGORITHMS = ["RS256"]

from opteryx_access import SudoRequiredError
from opteryx_access import require_sudo
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.secret_store import get_secret_value
from app.secret_store import decode_with_public_keys
from app.secret_store import load_public_keys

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
        headers = jwt.get_unverified_header(token)
    except TOKEN_ERRORS as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token header"
        ) from exc
    kid = headers.get("kid")

    # Check issuer/audience in the token claims (unverified) first
    try:
        claims_unverified = jwt.decode(token, options={"verify_signature": False})
    except TOKEN_ERRORS as exc:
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
        pub_keys = load_public_keys(kid)
    except RuntimeError as exc:
        logger.debug(f"load_public_keys raised: {exc}")
        pub_keys = []

    # exp, nbf, iat, iss and aud are all verified by default; these must be present.
    options = {"require": ["exp", "iss"]}

    # If we got a public key from the secret store, use it directly
    if pub_keys:
        try:
            claims = decode_with_public_keys(
                kid,
                pub_keys,
                lambda key: jwt.decode(
                    token,
                    key,
                    algorithms=ALLOWED_ALGORITHMS,
                    options=options,
                    issuer=issuer,
                    audience=audience,
                ),
                (jwt.InvalidSignatureError,),
            )
            # Add token_type to indicate this is a user token
            claims["token_type"] = "user"
            return claims
        except TOKEN_ERRORS as exc:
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


def require_sudo_mode(claims: Dict[str, Any], action: str) -> None:
    """403 `sudo_required` unless the caller's token is in sudo mode.

    Call it once everything else has been checked and before anything is written,
    so nobody is asked for an emailed code they could not use. Studio's prompt
    opens on this body and then sends the request again.
    """
    try:
        require_sudo(action, claims.get("sudo_until"))
    except SudoRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "sudo_required",
                "action": action,
                "message": "This needs sudo mode. Enter it in Opteryx Studio and try again.",
            },
        ) from exc


def _read_secret(secret_name: str) -> Optional[str]:
    try:
        return get_secret_value(secret_name) or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Producers by Google identity (SEC-06 CTRL-7; opteryx-infrastructure
# docs/sec-02/admin-identity-proposal.md §4).
#
# A producer sends `Authorization: Bearer <Google ID token>` minted for its own
# runtime service account: by Cloud Tasks (`oidc_token` on the task) or by the
# metadata server (`fetch_id_token`). There is nothing to copy: a token lives
# under an hour, names one audience, and says which service account sent it.
#
# The allow-list holds each producer SA's numeric unique id - the token's `sub` -
# never its email. An email is recycled: delete a service account, create one
# with the same name, and the email comes back with none of the history; the
# `sub` does not (authenticate.opteryx's `app/federated_credentials.py` makes
# the same rule for the same reason). Find it with
#   gcloud iam service-accounts describe <email> --format='value(uniqueId)'
# ---------------------------------------------------------------------------

# Config key: comma-separated numeric `sub`s of the service accounts allowed to
# write bells. Unset or empty: no identity is a producer, and only the shared
# token (while it is still accepted) gets through.
PRODUCER_SUBS_KEY = "NOTIFICATIONS_PRODUCER_SUBS"

# Config key and default for the audience a producer mints its token for. The
# route's own public URL, so a token minted for any other service is refused
# here, and one minted for this route is worth nothing anywhere else.
OIDC_AUDIENCE_KEY = "NOTIFICATIONS_OIDC_AUDIENCE"
DEFAULT_OIDC_AUDIENCE = "https://control.opteryx.app/v1/internal/notifications"


def verify_google_identity(token: str, audience: str) -> dict:
    """Claims of a Google-issued OIDC identity token, or an exception.

    google-auth checks the signature against Google's published certificates,
    the expiry, the issuer (`accounts.google.com`) and the audience. The same
    call dispatch.opteryx's `/tick` makes. Module-level so a test can patch it
    without touching the network.
    """
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token

    return id_token.verify_oauth2_token(token, google_requests.Request(), audience=audience)


def _allowed_subs(key: str, log_prefix: str) -> frozenset:
    """Allow-listed service account `sub`s from the config key `key`.

    An entry that is not all digits is dropped and logged, not matched: it is
    almost certainly an email pasted where the unique id belongs, and matching
    on it would be exactly the recycled-name binding this list exists to avoid.
    """
    raw = get_config(key, "") or ""
    subs = set()
    for entry in str(raw).split(","):
        entry = entry.strip()
        if not entry:
            continue
        if not entry.isdigit():
            logger.error(
                f"{log_prefix}_subs_invalid_entry - {key} holds "
                f"{entry!r}, which is not a service account's numeric unique id; ignored"
            )
            continue
        subs.add(entry)
    return frozenset(subs)


def _producer_subs() -> frozenset:
    """The allow-listed notification producer `sub`s from config."""
    return _allowed_subs(PRODUCER_SUBS_KEY, "notifications.producer")


def _bearer(authorization: Optional[str]) -> Optional[str]:
    # `isinstance`, because a direct call (a test, an in-process caller) that
    # omits the argument gets FastAPI's `Header(None)` marker, not None.
    if not isinstance(authorization, str):
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _producer_identity(token: str) -> tuple[str, str]:
    """`(sub, email)` of an allow-listed producer, or HTTPException."""
    allowed = _producer_subs()
    if not allowed:
        # Refused BEFORE verifying: there is nothing to compare the token to,
        # and verifying would cost a fetch of Google's certificates for a
        # request that cannot pass.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="no notification producer identities are configured",
        )
    audience = get_config(OIDC_AUDIENCE_KEY, DEFAULT_OIDC_AUDIENCE) or DEFAULT_OIDC_AUDIENCE
    try:
        claims = verify_google_identity(token, audience)
    except Exception as exc:  # any verification failure is a 401, whatever its type
        logger.info(f"notifications.oidc_token_rejected - {type(exc).__name__}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or expired identity token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    sub = str(claims.get("sub") or "")
    email = str(claims.get("email") or "")
    if sub not in allowed:
        logger.warning(
            f"notifications.oidc_not_a_producer - sub={sub or '(absent)'} "
            f"email={email or '(absent)'} is not in {PRODUCER_SUBS_KEY}"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"{email or 'this identity'} is not a notification producer",
        )
    return sub, email


def require_notification_token(
    x_admin_token: Optional[str] = Header(None),
    user_agent: Optional[str] = Header(None),
    authorization: Optional[str] = Header(None),
) -> None:
    """Require a notification producer: by Google identity, or by shared secret.

    Used by the notification writer, which no human calls: a producer is
    `jobs` finishing a query or `upload` finishing an import, neither of which
    holds a user JWT at the moment it has something to say. That is why this
    route does not simply forward the caller's token the way the service
    account routes do - there is no caller to forward.

    Two ways in, during the move from one to the other:

      - **OIDC** (the destination): `Authorization: Bearer <Google ID token>`
        for `DEFAULT_OIDC_AUDIENCE`, from a service account whose `sub` is in
        `NOTIFICATIONS_PRODUCER_SUBS`. Reads no secret.
      - **The shared secret** (interim, being retired): `X-Admin-Token` holding
        `notifications-producer-token`. `sudo-password`, the platform admin
        secret producers used to send, is not accepted (SEC-02 phase F).

    Every accepted request logs `notifications.producer_auth path=<path>`, one
    line each, so the shared secret's retirement can be proven from the logs:
    when no `path=shared_token` line has appeared for the agreed window, no
    producer depends on it.

    A request carrying both is judged on its bearer first. If the bearer is
    refused and a shared secret is also present, the secret is tried and the
    refusal is logged as `notifications.oidc_fallback`. This makes the deploy
    order free during the dual-accept phase (a producer can ship OIDC before
    its `sub` is allow-listed) at no cost to security: the secret alone would
    have been accepted anyway. Once the secret is retired, the fallback has
    nothing to fall back to.

    A deployment that cannot read `NOTIFICATIONS_TOKEN_SECRET` refuses every
    caller on the secret path.
    """
    # A direct call that omits an argument gets FastAPI's `Header(None)`
    # marker, which is truthy; it must read as "no header", not as a token.
    if not isinstance(x_admin_token, str):
        x_admin_token = None
    if not isinstance(user_agent, str):
        user_agent = None

    bearer = _bearer(authorization)
    if bearer:
        try:
            sub, email = _producer_identity(bearer)
        except HTTPException as refused:
            if not x_admin_token:
                raise
            logger.warning(
                f"notifications.oidc_fallback - bearer refused ({refused.detail}); "
                f"trying the shared token; user_agent={user_agent!r}"
            )
        else:
            logger.info(f"notifications.producer_auth path=oidc sub={sub} email={email}")
            return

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
        # The user agent is the only thing that says WHICH producer is still on
        # the shared secret: the catalog library sends its own, the worker's and
        # xb500's direct calls send python-requests'.
        logger.info(f"notifications.producer_auth path=shared_token user_agent={user_agent!r}")
        return

    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="invalid notification token")


# ---------------------------------------------------------------------------
# The domain re-verification trigger (docs/design/domain-locking.md §5).
#
# `POST /v1/internal/domains/reverify` is called by a scheduler, never a person,
# with a Google OIDC token minted for its own service account - the pattern
# dispatch.opteryx's `/tick` uses. OIDC only: the shared notification secret is
# held by every producer, the customer-SQL worker included, and must not be able
# to start a job that can lift a customer's domain lock.
# ---------------------------------------------------------------------------

REVERIFY_CALLER_SUBS_KEY = "DOMAIN_REVERIFY_CALLER_SUBS"
REVERIFY_OIDC_AUDIENCE_KEY = "DOMAIN_REVERIFY_OIDC_AUDIENCE"
DEFAULT_REVERIFY_OIDC_AUDIENCE = "https://control.opteryx.app/v1/internal/domains/reverify"


def _require_scheduler(
    authorization: Optional[str], subs_key: str, audience: str, event: str, job: str
) -> str:
    """The `sub` of a scheduler allow-listed in `subs_key`, or HTTPException.

    With no caller configured the route is closed to everyone, refused before
    the token is even looked at - a misdeployed service fails closed.
    """
    allowed = _allowed_subs(subs_key, f"{event}_caller")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"no {job} caller is configured",
        )
    token = _bearer(authorization)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="a Google OIDC identity token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = verify_google_identity(token, audience)
    except Exception as exc:  # any verification failure is a 401, whatever its type
        logger.info(f"{event}_token_rejected - {type(exc).__name__}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or expired identity token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    sub = str(claims.get("sub") or "")
    if sub not in allowed:
        logger.warning(
            f"{event}_not_allowed - sub={sub or '(absent)'} "
            f"email={claims.get('email') or '(absent)'}"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"this identity may not run {job}",
        )
    return sub


def require_reverification_caller(authorization: Optional[str] = Header(None)) -> str:
    audience = (
        get_config(REVERIFY_OIDC_AUDIENCE_KEY, DEFAULT_REVERIFY_OIDC_AUDIENCE)
        or DEFAULT_REVERIFY_OIDC_AUDIENCE
    )
    return _require_scheduler(
        authorization,
        REVERIFY_CALLER_SUBS_KEY,
        audience,
        "domains.reverify",
        "re-verification",
    )


ACCOUNT_CLEANUP_CALLER_SUBS_KEY = "WORKSPACE_ACCOUNTS_CALLER_SUBS"
ACCOUNT_CLEANUP_OIDC_AUDIENCE = (
    "https://control.opteryx.app/v1/internal/workspace-accounts/delete-unused"
)


def require_account_cleanup_caller(authorization: Optional[str] = Header(None)) -> str:
    return _require_scheduler(
        authorization,
        ACCOUNT_CLEANUP_CALLER_SUBS_KEY,
        ACCOUNT_CLEANUP_OIDC_AUDIENCE,
        "workspace_accounts.cleanup",
        "account cleanup",
    )
