"""`/v1/notifications` endpoints - the bell in the Studio status bar.

Design: `web.opteryx/NOTIFICATIONS-DESIGN.md` (which describes this living in
authenticate.opteryx; `app/notifications.py` records why it is here instead).

Two audiences, two auth schemes, and the split is the point:

  - **The reader** is the principal itself, on an ordinary bearer token. Every
    route resolves the feed from the token's `sub`, never from a path or query
    parameter, so there is no route here that can be pointed at another
    account's notifications.

  - **The writer** is a producing service - `jobs` on a long-running query,
    `upload` on a finished import - on a Google ID token for its own service
    account, allow-listed by `sub` (`NOTIFICATIONS_PRODUCER_SUBS`), or, while
    it is being retired, the producers' shared secret
    `notifications-producer-token` sent as `X-Admin-Token` (see
    `deps.require_notification_token`). This service stays the only writer to
    `notifications/{client_id}/items`: if four services wrote there directly,
    four services would own the document shape. Producers *inside* this
    service call `notifications.create()` directly and do not go near this
    route.

A producer can still put any title and body in any principal's feed; what it
cannot do is make the bell lead out of the Studio. `target.url` must be a
Studio path (`notifications.validate_target`), so a compromised producer's
bell can mislead but cannot send the reader to another site.
"""

from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Path
from fastapi import Query
from fastapi import status
from opteryx_shared_services.logging import get_logger
from pydantic import BaseModel
from pydantic import Field

from app import notifications
from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.auth.deps import require_notification_token
from app.docs import docs_metadata

logger = get_logger()

router = APIRouter(tags=["Notifications"])

# Long enough that a normal feed arrives in one request, short enough that a
# caller cannot ask this service to serialise an unbounded page.
_MAX_LIMIT = 100

# The `sub` of an authenticate.opteryx token: 4-64 chars, leading letter. Held
# as a field constraint rather than a hand-rolled check so a producer sending a
# malformed recipient gets the field named back at it. This is the shape of an
# EXISTING principal (opteryx_shared_services.usernames.PRINCIPAL_PATTERN), so
# it still admits the hyphens older accounts were created with. `$`, not `\Z`:
# pydantic compiles this with Rust's regex, where `$` is the true end of input
# and `\Z` is not supported.
_CLIENT_ID_PATTERN = r"^[a-zA-Z][a-zA-Z0-9_-]{3,63}$"

# The optional idempotency key a producer supplies as the notification's id.
# Constrained to what is safe as a Firestore document id and long enough not to
# collide by accident - a uuid4 hex is 32. Rejected rather than sanitised: an id
# this service quietly rewrote would no longer be the one the producer retries
# with, which defeats the whole point of accepting one.
_NOTIFICATION_ID_PATTERN = r"^[A-Za-z0-9_-]{8,64}$"


class NotificationCreate(BaseModel):
    """One notification, addressed to one principal.

    `client_id` is explicit and singular: this route resolves no audiences. A
    producer that wants to reach several people sends several requests, and a
    producer that wants to reach "the owners of X" resolves that itself
    (design doc §9) - including the producers inside this service, which have
    `access` and `members` to hand.
    """

    client_id: str = Field(..., pattern=_CLIENT_ID_PATTERN)
    # The idempotency key. Optional: a producer that posts once and does not
    # retry needs none, and omitting it keeps the previous behaviour exactly.
    # Supplying it makes a retry address the document the first attempt wrote,
    # instead of adding a second identical bell to someone's feed.
    id: Optional[str] = Field(None, pattern=_NOTIFICATION_ID_PATTERN)
    kind: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=200)
    body: str = Field("", max_length=2000)
    # Where clicking it goes. `url`, if present, must be a Studio path; a
    # target that would lead anywhere else is a 400 (`validate_target`).
    target: Optional[Dict[str, Any]] = None
    severity: str = "info"
    expires_at: Optional[int] = None


@router.get(
    "/v1/notifications",
    **docs_metadata(
        summary="List notifications",
        description="The caller's own notification feed, newest first, with the unread count.",
    ),
)
def list_notifications(
    limit: int = Query(50, ge=1, le=_MAX_LIMIT),
    claims: Dict[str, Any] = Depends(require_bearer_token),
):
    client_id, _ = extract_identity_and_scopes_from_claims(claims)
    return notifications.list_for(client_id, limit=limit)


@router.post(
    "/v1/notifications/read-all",
    **docs_metadata(
        summary="Mark all notifications read",
        description="Marks every unread notification in the caller's feed as read.",
    ),
)
def read_all_notifications(claims: Dict[str, Any] = Depends(require_bearer_token)):
    client_id, _ = extract_identity_and_scopes_from_claims(claims)
    return {"status": "ok", "updated": notifications.mark_all_read(client_id)}


@router.post(
    "/v1/notifications/{notification_id}/read",
    **docs_metadata(
        summary="Mark a notification read",
        description="Marks one of the caller's own notifications as read.",
    ),
)
def read_notification(
    notification_id: str = Path(..., min_length=1, max_length=64),
    claims: Dict[str, Any] = Depends(require_bearer_token),
):
    client_id, _ = extract_identity_and_scopes_from_claims(claims)
    if not notifications.mark_read(client_id, notification_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="notification not found")
    return {"status": "ok"}


@router.post(
    "/v1/notifications/{notification_id}/dismiss",
    **docs_metadata(
        summary="Dismiss a notification",
        description="Removes one of the caller's own notifications from the feed.",
    ),
)
def dismiss_notification(
    notification_id: str = Path(..., min_length=1, max_length=64),
    claims: Dict[str, Any] = Depends(require_bearer_token),
):
    client_id, _ = extract_identity_and_scopes_from_claims(claims)
    if not notifications.dismiss(client_id, notification_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="notification not found")
    return {"status": "ok"}


@router.post(
    "/v1/internal/notifications",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_notification_token)],
    **docs_metadata(
        public=False,
        summary="Create a notification",
        description=(
            "Service-to-service. Writes one notification into one principal's feed. "
            "Send `id` as an idempotency key to make retries safe."
        ),
    ),
)
def create_notification(payload: NotificationCreate):
    try:
        created = notifications.create(
            payload.client_id,
            notification_id=payload.id,
            kind=payload.kind,
            title=payload.title,
            body=payload.body,
            target=payload.target,
            severity=payload.severity,
            expires_at=payload.expires_at,
        )
    except ValueError as exc:
        # The caller is another service; a malformed notification is its bug
        # to fix, so say which field rather than returning a generic 400.
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    # 201 either way: a retry that finds its own earlier write is a success, and
    # anything else would have Cloud Tasks retry a request that already landed.
    # The body says which, for a producer that wants to know.
    return {
        "id": created["id"],
        "status": "created" if created.get("created", True) else "duplicate",
    }
