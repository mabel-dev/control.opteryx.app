"""Starring a workspace - `PUT` / `DELETE /v1/workspaces/{name}/favourite`.

A star is an edge between the caller and a workspace, stored on the workspace
side as one near-empty document whose existence is the fact:

    catalogs:{workspace}/$favourites/starred/{principal}

Its shape, why it lives there and why there is no index are
`opteryx_catalog.favourites`' to explain; this module is the only thing that
WRITES it. It is read by odata.opteryx's service document, folded into the
`get_all()` that document already issues, and surfaced to the Studio as a
`Custom.Favourites` annotation. See web.opteryx `FAVOURITES-DESIGN.md`.

── Why an API and not `ALTER WORKSPACE` ────────────────────────────────────
Every DDL verb changes the object for everyone; a star changes nothing anyone
else can observe. DDL is owner-gated; a star must be a reader's to set. And a
statement would count against the free tier's query allowance and land in the
Studio's query history. So this is the entire write surface - the same
conclusion `WORKSPACE-CATALOG-DESIGN.md` reaches for bindings, by a different
route.

── The authorisation rule, stated because the location implies otherwise ──
The document sits inside the workspace's own tree, which would ordinarily
mean workspace-write. It does not:

    A caller may create or delete EXACTLY ONE document, whose id is their
    own token identity, and only if they can already READ the workspace.

Not "may write the workspace". The document id is derived from the token and
never accepted from the request, so there is no path by which a caller writes
another principal's star. `_can_read_workspace` is the read test, and it
honours the same things the Studio's tree does - an issued grant of any
READ-capable role anywhere in the workspace, a wildcard-principal grant, and
the implicit grants everyone holds on `public` and their own `personal` -
because "can I star it" has to agree with "can I see it".

── One answer for "no such workspace" and "not yours" ─────────────────────
404 for both, with the same detail, following the convention set on the
workspace-catalog routes: a 403 would confirm a workspace IS real to anyone
holding any token, making this a workspace-name oracle.

── The library is imported lazily ─────────────────────────────────────────
`opteryx_catalog.favourites` ships in opteryx-catalog >= 0.4.165. An older
installed release 501s here with a message naming the fix, rather than
failing at import and taking every other route in this service down with it.
"""

from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Response
from fastapi import status
from opteryx_shared_services.logging import get_logger

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.core import _get_firestore_client
from app.workspaces import CATALOG_RESERVED_MARKER
from app.workspaces import _catalog_database
from app.workspaces import read_catalog_properties

logger = get_logger()

router = APIRouter(tags=["Favourites"])

# Same string, same reason, as the workspace-catalog routes - see the module
# docstring. Imported rather than restated so the two can never drift into
# telling a workspace's existence apart by their wording.
from app.routes.v1.workspace_catalog import _NOT_FOUND_OR_NOT_VISIBLE  # noqa: E402

# Real to the tree (odata's service document special-cases the same names) and
# starrable, with their read permission coming from an implicit grant rather
# than a stored one. Imported rather than restated for the same reason as
# `_NOT_FOUND_OR_NOT_VISIBLE` above: one definition, derived from
# `opteryx_access.RESERVED_WORKSPACES`, so this and the catalog routes cannot
# drift about which names are reserved.
from app.routes.v1.workspace_catalog import IMPLICIT_WORKSPACES  # noqa: E402,F401

FAVOURITES_LIB_MINIMUM = "0.4.165"


def _favourites_lib():
    try:
        from opteryx_catalog import favourites
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="favourites need an opteryx-catalog release that ships "
            f"opteryx_catalog.favourites (>= {FAVOURITES_LIB_MINIMUM})",
        ) from exc
    return favourites


def _catalogs_db():
    # Local rather than imported from workspace_catalog so a test can point
    # THIS module's client at a fake - the lookup has to happen in the
    # namespace the test patches.
    db = _get_firestore_client(_catalog_database())
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        )
    return db


def _workspace_exists_or_404(name: str) -> None:
    if name in IMPLICIT_WORKSPACES:
        return
    props = read_catalog_properties(name)
    if props is None or props.get(CATALOG_RESERVED_MARKER):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND_OR_NOT_VISIBLE
        )


def _read_capable(policies, name: str, identity: str) -> bool:
    """Whether `identity` can see workspace `name`, given its stored policies.

    DECIDED BY `opteryx_access` where it can be: which roles may READ is
    `action_allowed_for_role`, and what everyone implicitly holds is
    `implicit_grants` - the same declarations the engine enforces with.

    An issued grant qualifies wherever in the workspace it points. A reader
    granted `ws.coll.*` sees `ws` in their tree (the service document lists
    the datasets they can read and the workspace row is derived from them),
    so they may star it; `can_perform_workspace_action` would refuse them for
    not covering the whole workspace, which is the right rule for ALTER and
    the wrong one here.

    A wildcard-principal grant counts, because the tree counts it: a human's
    token carries wildcard grants (`fetch_policies_for_principal`,
    include_wildcard) and shows them the workspace. The STAR is still keyed
    by a concrete identity - `opteryx_catalog.favourites` refuses `*`
    outright - so honouring the wildcard here decides WHO MAY SEE the
    workspace, never whose star is whose. This is the mirror of the rule in
    that module, and both are deliberate.

    Takes policies rather than reading them, so counting the stars on a
    workspace (`_live_star_count`) tests N principals against one read
    instead of N.
    """
    from opteryx_access import action_allowed_for_role
    from opteryx_access import implicit_grants
    from opteryx_access.patterns import normalize

    for implicit in implicit_grants(identity):
        if implicit.pattern.split(".", 1)[0] == name and action_allowed_for_role(
            implicit.role, "READ"
        ):
            return True

    if name in IMPLICIT_WORKSPACES:
        # Nothing issued lives under these; the implicit pass above was the
        # whole answer.
        return False

    me = normalize(identity)
    for policy in policies:
        if normalize(policy.principal) in (me, "*") and action_allowed_for_role(
            policy.role, "READ"
        ):
            return True
    return False


def _policies_for(db, name: str):
    """A workspace's stored policies, or [] if they cannot be read. Failing
    closed here is what makes every caller below fail closed."""
    if name in IMPLICIT_WORKSPACES:
        return []
    from app.routes.v1.access import _workspace_policies

    try:
        return _workspace_policies(db, name)
    except Exception as exc:
        logger.debug(f"Failed to read grants for favourites on {name!r}: {exc}")
        return []


def _can_read_workspace(db, name: str, identity: str) -> bool:
    """Whether `identity` can see `name` in their tree, so may star it."""
    return _read_capable(_policies_for(db, name), name, identity)


def star_state(db, name: str, identity: str) -> tuple[Optional[int], bool]:
    """`(count, starred_by_this_caller)` for workspace `name`.

    One listing answers both, which is the whole reason they are reported
    together: the management page draws a single control - a star toggle
    carrying its own count - and asking two routes for the two halves would
    let it render "Starred" beside a count that disagreed.

    `starred` is False whenever the count is unknown; a caller that cannot
    learn the count cannot act on the button either (the write endpoint 501s
    on the same missing library), so the page hides the control entirely.
    """
    principals = _starred_principals(db, name)
    if principals is None:
        return None, False

    me = _normalize(identity)
    mine = any(_normalize(p) == me for p in principals)

    if not principals:
        return 0, False
    policies = _policies_for(db, name)
    live = sum(1 for principal in principals if _read_capable(policies, name, principal))
    return live, mine


def _normalize(value: str) -> str:
    from opteryx_access.patterns import normalize

    return normalize(value or "")


def _starred_principals(db, name: str) -> Optional[list]:
    """Everyone whose star is stored on `name`, or None if we cannot say."""
    try:
        from opteryx_catalog import favourites
    except ImportError:
        return None
    try:
        return favourites.starred_principals(db, name)
    except Exception as exc:
        logger.debug(f"Failed to list stars on {name!r}: {exc}")
        return None


def live_star_count(db, name: str) -> Optional[int]:
    """How many people currently have `name` starred.

    A COUNT, deliberately, and not the principals behind it. The workspace's
    owner can already see who holds a grant, so the names would not be a new
    disclosure of ACCESS - but who chose to star something is a preference,
    not an access fact, and reporting it is a decision nobody has asked for.
    A number answers "is this workspace relied on?" without making anyone's
    shortcuts visible. See FAVOURITES-DESIGN.md section 8.

    FILTERED against the live grants, not a raw document count. Revoking
    someone's access does not delete their star (nothing sweeps them, by
    design - see the note in `opteryx_catalog.favourites`), so a raw count
    drifts upward forever and reports people who cannot open the workspace
    at all. A number a human reads and acts on has to mean what it says.

    Returns None - not 0 - when the library is too old to answer. The caller
    omits the field entirely in that case, so a UI can tell "nobody has
    starred this" from "this deployment cannot say", which are very different
    things to show a workspace owner.
    """
    principals = _starred_principals(db, name)
    if principals is None:
        return None
    if not principals:
        return 0
    policies = _policies_for(db, name)
    return sum(1 for principal in principals if _read_capable(policies, name, principal))


def _resolve(name: str, claims: Dict[str, Any]):
    """The (library, db, identity) a star or unstar needs, or the HTTPException
    that stands in for them. Library first: a missing release must say so
    rather than masquerade as a missing workspace."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    lib = _favourites_lib()
    _workspace_exists_or_404(name)
    db = _catalogs_db()
    if not _can_read_workspace(db, name, identity):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND_OR_NOT_VISIBLE
        )
    return lib, db, identity


@router.put("/v1/workspaces/{name}/favourite", status_code=status.HTTP_204_NO_CONTENT)
def star_workspace(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Response:
    """Star `name` for the caller. Idempotent: starring twice is one star."""
    lib, db, identity = _resolve(name, claims)
    try:
        lib.star(db, name, identity)
    except ValueError as exc:
        # The library refuses an unusable principal (empty, or the wildcard).
        # A token cannot ordinarily carry one, so this is a 400, not a 500.
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/v1/workspaces/{name}/favourite", status_code=status.HTTP_204_NO_CONTENT)
def unstar_workspace(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Response:
    """Unstar `name` for the caller. Idempotent: unstarring something never
    starred is still "not starred", and is 204."""
    lib, db, identity = _resolve(name, claims)
    try:
        lib.unstar(db, name, identity)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router", "live_star_count", "star_state"]
