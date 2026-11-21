"""The bell feed: notifications addressed to one principal.

Design: `web.opteryx/NOTIFICATIONS-DESIGN.md`. That document places this in
`authenticate.opteryx`, where it was first built; it lives here instead
because a bell feed authenticates nothing. It is account-scoped state about
what happened to you, which is this service's charter, and three of the five
kinds below (`account.created`, `grant.added`, `grant.revoked`) are produced
a few modules away rather than over HTTP. The group fan-out the design defers
(§9) needs `access` and `members`, both of which are here and neither of
which is there.

The two things worth carrying in your head while reading this module:

  - **One recipient per document.** Every notification lives under
    `notifications/{client_id}/items`, so the path is the authorization
    model - there is no query that could hand a caller someone else's feed,
    and nothing here filters by identity because nothing here needs to.

  - **Read state is server-side.** The Studio's mock kept it in
    `localStorage`, which is per-browser: a notification dealt with on your
    desktop reappeared on your laptop. That behaviour is what teaches people
    to ignore bells, and removing it is most of the point of this feed.

The recipient is a `client_id` - the `sub` an authenticate.opteryx token
carries - not a billing account id. A feed belongs to whoever reads it, and
the people on one billing account do not share a bell.

Group-addressed notifications ("everyone who owns this dataset", which the
recommender will want) are deliberately not built - see the design doc §9.
Two fields exist here only to keep that door open: `dedupe_key`, which stays
null for now, and `dismissed_at`, which is why dismissal is a flag rather than
a delete. Retrofitting either once producers exist means backfilling documents
whose provenance is gone.
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import datetime
from datetime import timezone
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

from app.core import _get_firestore_client

logger = get_logger()

# Root of the feed tree. A collection of its own rather than a subcollection of
# `billing_accounts` or of authenticate.opteryx's `clients/{client_id}`: the
# recipient is a principal, and this service should not be a second writer into
# a tree another service owns.
NOTIFICATIONS = "notifications"
ITEMS = "items"

# A feed is a thing you skim, not a thing you page through. The cap bounds
# both the read and the bill: a producer that runs away degrades one user's
# feed instead of the Firestore invoice. Oldest *read* documents are pruned
# first, so an unread backlog survives a burst of read noise.
MAX_PER_USER = 200

# Every notification lives for a week regardless of kind. A Firestore TTL
# policy on `expires_at` does the deleting, so nothing here has to run a
# cleanup job - see `gcloud firestore fields ttls update` in the deploy notes.
#
# `expires_at` is the one time field stored as a Timestamp rather than epoch
# milliseconds: a TTL policy silently skips any document whose field is not a
# Timestamp, so an integer here means nothing is ever deleted.
_TTL_MS = 7 * 24 * 60 * 60 * 1000


def _ms_to_timestamp(ms: int) -> datetime:
    """Epoch milliseconds as a UTC datetime, which Firestore stores as a Timestamp."""
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc)

SEVERITIES = ("info", "action")

# Where a bell may send its reader: a page of the Studio, and nowhere else
# (SEC-06 CTRL-7, decision D5 in opteryx-infrastructure
# docs/sec-02/admin-identity-proposal.md).
#
# The Studio's bell (web.opteryx `static/js/notifications.js`, `navigate`)
# assigns `target.url` to `location.href`. Anything a producer puts there is
# followed on one click from a trusted UI: `https://evil.example/login` is a
# phishing page with our bell's credibility, and `javascript:` runs in the
# Studio's origin. Producers are the services least trusted here (the worker
# runs customer SQL), so the feed refuses any `url` that is not a same-origin
# path under `/studio/`.
#
# The pattern is an allow-list of characters, not a block-list of schemes: it
# starts with exactly one `/`, so no scheme and no protocol-relative `//host`;
# no backslash, which browsers read as `/` (`/\evil.example`); and a query and
# fragment of plain URL characters, for a page that takes a parameter. `..` and
# `//` inside the path are refused separately below.
STUDIO_URL_PATTERN = re.compile(
    r"/studio/[A-Za-z0-9._~/-]*"
    r"(?:\?[A-Za-z0-9._~%/=&+,:-]*)?"
    r"(?:#[A-Za-z0-9._~%/=&+,:-]*)?"
)
# `route` is the Studio shell's own name for the page (`permissions`,
# `settings`), set as `location.hash` and handed to `render_route`.
STUDIO_ROUTE_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_TARGET_URL = 512


def validate_target(target: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """`target` unchanged if it can only lead into the Studio; ValueError if not.

    Only the two fields the Studio navigates on are checked: `url` and `route`.
    Other keys are data the bell displays nothing of and follows nowhere - the
    catalog's task bells carry `{kind, workspace, collection, object}` - so they
    pass as they are.
    """
    if not target:
        return None
    if not isinstance(target, dict):
        raise ValueError("target must be an object")
    if "url" in target:
        url = target["url"]
        path = url.split("?", 1)[0].split("#", 1)[0] if isinstance(url, str) else ""
        if (
            not isinstance(url, str)
            or len(url) > MAX_TARGET_URL
            or not STUDIO_URL_PATTERN.fullmatch(url)
            or "//" in path
            or any(segment in ("..", ".") for segment in path.split("/"))
        ):
            raise ValueError("target.url must be a Studio path, beginning /studio/")
    if "route" in target:
        route = target["route"]
        if not isinstance(route, str) or not STUDIO_ROUTE_PATTERN.fullmatch(route):
            raise ValueError("target.route must be a Studio route name")
    return target


def notifications_ref(db, client_id: str):
    """The notification feed for `client_id`.

    Every notification is addressed to exactly one principal, so this path is
    also the authorization model: a caller can only ever be handed the feed
    under their own client_id. See NOTIFICATIONS-DESIGN.md §2.
    """
    return db.collection(NOTIFICATIONS).document(client_id).collection(ITEMS)


def notification_ref(db, client_id: str, notification_id: str):
    """A single notification belonging to `client_id`."""
    return notifications_ref(db, client_id).document(notification_id)


def _now_ms() -> int:
    return int(time.time() * 1000)


def new_notification_doc(
    kind: str,
    title: str,
    body: str = "",
    target: Optional[Dict[str, Any]] = None,
    severity: str = "info",
    expires_at: Optional[int] = None,
    dedupe_key: Optional[str] = None,
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Shape for a `notifications/{client_id}/items/{id}` document.

    Split out from `create` so the shape can be asserted without a Firestore
    client, the same way `new_workspace_doc` is in `app/workspaces.py`.
    """
    if not kind:
        raise ValueError("kind is required")
    if not title:
        raise ValueError("title is required")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}, got {severity!r}")
    # Here rather than on the route, so the in-process producers (the Stripe
    # webhook's billing bells) are held to the same rule as the HTTP ones.
    target = validate_target(target)

    created = now_ms if now_ms is not None else _now_ms()

    return {
        "kind": kind,
        "title": title,
        "body": body or "",
        # Where clicking the notification should take the reader. A
        # notification you cannot act on from is a log line.
        "target": target or None,
        "severity": severity,
        "created_at": created,
        "read_at": None,
        "dismissed_at": None,
        # Callers pass epoch ms like every other time field; it is stored as a
        # Timestamp because that is the only type the TTL policy acts on.
        "expires_at": _ms_to_timestamp(
            expires_at if expires_at is not None else created + _TTL_MS
        ),
        # Reserved for group fan-out; see the module docstring.
        "dedupe_key": dedupe_key,
    }


def create(
    client_id: str, notification_id: Optional[str] = None, **fields: Any
) -> Dict[str, Any]:
    """Write one notification for `client_id` and return it with its id.

    In-process callers (a grant change, an account creation) should reach this
    function rather than the HTTP route: the route exists for the services that
    are not this one.

    `notification_id` is the IDEMPOTENCY KEY, and it is what makes this route
    safe to retry. Producers reach it through Cloud Tasks, which retries any
    non-2xx - so a request that lands, writes the document, and then loses its
    response is sent again, and with a server-generated id that put a second
    identical bell in the feed. Supplying the id makes the retry address the
    document it already wrote.

    A repeat is a NO-OP, not an overwrite: the stored document is returned
    untouched. Overwriting would resurrect a notification the reader had already
    read or dismissed between the two attempts, which is the same defect from
    the other end. `created` in the result says which happened.

    Read-then-write rather than a transaction. The window is between a producer's
    own retries, which Cloud Tasks serialises per queue, and the cost of losing
    that race is the duplicate this exists to avoid rather than anything worse.

    Distinct from `dedupe_key`, which is still unused: that is for collapsing one
    event addressed to many recipients (design doc §9). This identifies ONE
    document in ONE feed.
    """
    db = _get_firestore_client(database=get_config("PLATFORM_FIRESTORE_DATABASE", "(default)"))

    if notification_id is not None:
        existing = notification_ref(db, client_id, notification_id).get()
        if existing.exists:
            logger.info(
                f"notification already present, not rewritten - "
                f"client_id={client_id} id={notification_id}"
            )
            return {"id": notification_id, "created": False, **(existing.to_dict() or {})}
    else:
        notification_id = uuid.uuid4().hex

    doc = new_notification_doc(**fields)
    notification_ref(db, client_id, notification_id).set(doc)
    _prune(db, client_id)

    logger.info(f"notification created - client_id={client_id} kind={doc['kind']}")
    return {"id": notification_id, "created": True, **doc}


def list_for(client_id: str, limit: int = 50) -> Dict[str, Any]:
    """The feed for `client_id`, newest first, plus the unread count.

    Dismissed documents are filtered here rather than in the query. A
    `where("dismissed_at", "==", None)` alongside `order_by("created_at")`
    needs a composite index, and this collection is capped at MAX_PER_USER -
    paying for an index to avoid skipping a handful of documents in Python is
    the wrong trade, and an unbuilt index fails closed at runtime rather than
    at deploy.
    """
    from google.cloud import firestore

    db = _get_firestore_client(database=get_config("PLATFORM_FIRESTORE_DATABASE", "(default)"))
    query = (
        notifications_ref(db, client_id)
        .order_by("created_at", direction=firestore.Query.DESCENDING)
        .limit(MAX_PER_USER)
    )

    notifications: List[Dict[str, Any]] = []
    unread = 0
    for snapshot in query.stream():
        data = snapshot.to_dict() or {}
        if data.get("dismissed_at"):
            continue
        if not data.get("read_at"):
            unread += 1
        if len(notifications) < limit:
            notifications.append({"id": snapshot.id, **data})

    # `unread` counts the whole feed, not the returned page: a bell that says
    # "3" because that is all that fit on the page is a bell that lies.
    return {"notifications": notifications, "unread": unread}


def _stamp(client_id: str, notification_id: str, field: str) -> bool:
    """Set `field` to now on one notification. False if it does not exist."""
    db = _get_firestore_client(database=get_config("PLATFORM_FIRESTORE_DATABASE", "(default)"))
    ref = notification_ref(db, client_id, notification_id)
    if not ref.get().exists:
        return False
    ref.update({field: _now_ms()})
    return True


def mark_read(client_id: str, notification_id: str) -> bool:
    return _stamp(client_id, notification_id, "read_at")


def dismiss(client_id: str, notification_id: str) -> bool:
    """Dismissal is a flag, not a delete.

    A dismissal is a decision, and the group-notification suppression the
    design doc defers needs decisions to outlive the document that prompted
    them. The TTL policy does the actual removing.
    """
    return _stamp(client_id, notification_id, "dismissed_at")


def mark_all_read(client_id: str) -> int:
    """Mark every unread notification read. Returns how many were changed."""
    db = _get_firestore_client(database=get_config("PLATFORM_FIRESTORE_DATABASE", "(default)"))
    now = _now_ms()
    changed = 0
    for snapshot in notifications_ref(db, client_id).stream():
        data = snapshot.to_dict() or {}
        if data.get("read_at") or data.get("dismissed_at"):
            continue
        snapshot.reference.update({"read_at": now})
        changed += 1
    return changed


def _prune(db, client_id: str) -> None:
    """Hold the feed to MAX_PER_USER, dropping oldest-read first.

    Best-effort: a failure here must not fail the write that triggered it. The
    TTL policy is the real garbage collector, and the next create tries again.
    """
    try:
        from google.cloud import firestore

        snapshots = list(
            notifications_ref(db, client_id)
            .order_by("created_at", direction=firestore.Query.DESCENDING)
            .stream()
        )
        if len(snapshots) <= MAX_PER_USER:
            return

        # Keep unread ahead of read regardless of age, then oldest go first.
        surplus = sorted(
            snapshots,
            key=lambda s: (
                bool((s.to_dict() or {}).get("read_at")),
                -((s.to_dict() or {}).get("created_at") or 0),
            ),
        )[MAX_PER_USER:]
        for snapshot in surplus:
            snapshot.reference.delete()
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning(f"notification prune failed - client_id={client_id}: {exc}")


__all__ = [
    "NOTIFICATIONS",
    "ITEMS",
    "MAX_PER_USER",
    "SEVERITIES",
    "notifications_ref",
    "notification_ref",
    "new_notification_doc",
    "validate_target",
    "create",
    "list_for",
    "mark_read",
    "dismiss",
    "mark_all_read",
]
