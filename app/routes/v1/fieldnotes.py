"""Fieldnotes - `/v1/workspaces/{workspace}/fieldnotes[/{name}]`.

A fieldnote is a document of cells (queries, charts, inputs, prose) that
fieldnotes.opteryx.app runs in the reader's browser. It belongs to a workspace
and is stored inside it, beside the workspace's other `$` documents:

    catalogs:{workspace}/$fieldnotes/items/{name}

This module is the only thing that reads or writes that path. It serves the
DEFINITION only. The data a fieldnote shows is fetched by the reader's browser
from odata.opteryx with the reader's own token, so what a reader sees is
decided there, per table, by the access they hold - never by this service and
never by whoever wrote the fieldnote.

── Who may do what ─────────────────────────────────────────────────────────
    read / list     anyone who can READ the workspace, however narrowly -
                    the same test as starring it (`can_read_workspace`).
                    `demo` is readable by everyone, so its fieldnotes need no
                    token at all.
    read / list,    ALSO anyone, signed in or not, for a fieldnote its
    published       owners have published: granted READ to the principal
                    `anonymous` on `{workspace}.fieldnotes.{name}` (or on
                    `{workspace}.fieldnotes.*`, or `{workspace}.*`) -
                    `opteryx_access.fieldnote_resource`. Such a caller sees
                    only the published fieldnotes, never the rest of the
                    workspace's, and can edit none of them. This is the only
                    tokenless path outside `demo`: the definition is public by
                    the owners' choice, and the DATA it shows is still
                    decided by odata.opteryx per table, so publishing a
                    fieldnote never publishes a table it reads.
    write / delete  a caller whose grant covers the WHOLE workspace with a
                    role that may WRITE (`can_perform_workspace_action`). A
                    fieldnote is a workspace-level asset: a writer scoped to
                    one collection does not get to replace a page every
                    reader of the workspace opens.

── One answer for "no such workspace", "not yours" and "no such fieldnote" ──
404 with the workspace-catalog routes' wording, so this is not an oracle for
workspace or fieldnote names. A caller with NO token gets 401 for every
workspace that is not anonymously readable and every fieldnote that is not
published, whether or not it exists - which
is what lets the fieldnotes site send them to sign in without learning
anything either.

── The definition is stored as JSON text, not a Firestore map ──────────────
Cell documents nest arrays in arrays (`"on": ["code", "fips"]` inside a
`steps` list), which Firestore refuses. It is also opaque to this service by
design: the runtime that interprets it lives in the fieldnotes site
(mabel-dev/fieldnotes.opteryx.app), and only
the envelope checks below are this service's to make.

── No code in a stored fieldnote ───────────────────────────────────────────
A `js` cell names a module by path; the fieldnotes site only ever loads those
from its own shipped files. The path is checked here to be a plain relative
`<folder>/<file>.js`, so a stored fieldnote can never point a signed-in
reader's page at script from anywhere else.

── What a fieldnote reads: `reads` ────────────────────────────────────────
Every save records the datasets its `query` cells name, as `reads`
(["collection.table", …], sorted, de-duplicated), on the stored item. That
is the fieldnote's lineage: odata.opteryx lists it on the service document
so a dataset's page can show the fieldnotes that use it. A query cell only
ever reads its own workspace, so this discloses nothing across workspaces.
`js` cell modules can query too, but what they read is code, not data this
service can see; they are not in `reads`.

── Starring one: `$fieldnotes/starred/{principal}` ────────────────────────
    catalogs:{workspace}/$fieldnotes/starred/{principal}
        names: ["cve", "guide"]
One document per principal per workspace, beside the items, so dropping a
workspace clears both together (opteryx-catalog `drop_workspace`). Starring
needs the same read access as opening; the wildcard principal is refused,
as for workspace favourites (a wildcard star would be everyone's). Deleting
a fieldnote removes it from every list, so a later fieldnote of the same
name does not arrive already starred.

── Formerly "notebooks" (mabel-dev/opteryx.app#573) ────────────────────────
Renamed so nobody expects Jupyter. `/v1/workspaces/{workspace}/notebooks[/…]`
is still served, marked deprecated (OpenAPI `deprecated`, a `Deprecation`
header and a `Link` to the successor), with the same behaviour and the old
listing key `notebooks`. Storage moved from `$notebooks` to `$fieldnotes`;
scripts/move_notebooks_to_fieldnotes.py copies the old documents across.
"""

import json
import re
from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from fastapi import HTTPException
from fastapi import Response
from fastapi import status
from google.cloud import firestore  # type: ignore
from opteryx_shared_services.logging import get_logger
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.core import _get_firestore_client
from app.routes.v1.access import IMPLICIT_WORKSPACES
from app.routes.v1.access import WILDCARD_PRINCIPAL
from app.routes.v1.access import can_read_workspace
from app.routes.v1.access import policies_for
from app.routes.v1.workspace_catalog import _NOT_FOUND_OR_NOT_VISIBLE
from app.workspaces import CATALOG_RESERVED_MARKER
from app.workspaces import _catalog_database
from app.workspaces import read_catalog_properties

logger = get_logger()

router = APIRouter(tags=["Fieldnotes"])

FIELDNOTES_DOC = "$fieldnotes"
ITEMS_SUBCOLLECTION = "items"
STARRED_SUBCOLLECTION = "starred"

WORKSPACE_NAME = re.compile(r"^[a-z0-9_]{1,64}$")
# `new` is the designer's address for a fieldnote that does not exist yet.
FIELDNOTE_NAME = re.compile(r"^(?!new$)[a-z0-9][a-z0-9_-]{0,63}$")
CELL_ID = re.compile(r"^[a-z][a-z0-9_]*$")
JS_MODULE = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+\.js$")
DATA_FILE = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+\.json$")
# A query cell's dataset, in its own workspace: `collection/table`.
DATASET = re.compile(r"^[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")
CELL_TYPES = frozenset({"markdown", "input", "query", "transform", "chart", "row", "data", "js"})
MAX_DEFINITION_BYTES = 256 * 1024
MAX_CELLS = 400


class FieldnoteBody(BaseModel):
    document: Dict[str, Any]


# ---------------------------------------------------------------------------
# Who is asking
# ---------------------------------------------------------------------------


async def optional_bearer_token(
    authorization: Optional[str] = Header(None),
) -> Optional[Dict[str, Any]]:
    """Verified claims, or None for a request that carries no credentials.

    A request that DOES carry an Authorization header is held to it: a bad or
    expired token is a 401, not a quiet downgrade to anonymous - otherwise a
    signed-in reader whose token lapsed would be shown "not found" for a
    fieldnote they can open, with nothing telling the page to refresh.
    """
    if not authorization:
        return None
    return await require_bearer_token(authorization)


def _identity(claims: Optional[Dict[str, Any]]) -> Optional[str]:
    if claims is None:
        return None
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    return identity


def _catalogs_db():
    db = _get_firestore_client(_catalog_database())
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        )
    return db


def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_NOT_FOUND_OR_NOT_VISIBLE)


def _anonymous_may_read(workspace: str) -> bool:
    """Whether a caller with no identity reads `workspace` (today: `demo`).

    DECIDED BY `opteryx_access`, from the same implicit grants the engine
    enforces with, so this service keeps no list of its own."""
    from opteryx_access import action_allowed_for_role
    from opteryx_access import workspace_roles

    return any(action_allowed_for_role(role, "READ") for role in workspace_roles(workspace, None))


def _require_read(db, workspace: str, identity: Optional[str]) -> None:
    if not WORKSPACE_NAME.match(workspace):
        raise _not_found()
    if identity is None:
        if not _anonymous_may_read(workspace):
            # The same answer for every such workspace, real or not.
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="sign in to open this fieldnote",
                headers={"WWW-Authenticate": 'Bearer realm="opteryx"'},
            )
        return
    if workspace not in IMPLICIT_WORKSPACES:
        props = read_catalog_properties(workspace)
        if props is None or props.get(CATALOG_RESERVED_MARKER):
            raise _not_found()
    if not can_read_workspace(db, workspace, identity):
        raise _not_found()


def _published(db, workspace: str) -> list:
    """The grants `workspace`'s owners have issued to `anonymous`, as the check takes them.

    Read from the same stored policies as every other check here; `[]` for an
    implicit workspace (`demo` is open by its implicit grant instead) and, as
    `policies_for` fails closed, when they cannot be read."""
    from opteryx_access import ANONYMOUS_PRINCIPAL
    from opteryx_access.patterns import normalize

    return [
        policy.as_grant()
        for policy in policies_for(db, workspace)
        if normalize(policy.principal) == ANONYMOUS_PRINCIPAL
    ]


def _is_published(published: list, workspace: str, name: str) -> bool:
    """Whether `published` lets anyone at all READ fieldnote `name`.

    DECIDED BY `opteryx_access`, asked as the anonymous caller, so the
    reader-only cap and every pattern rule are the engine's own."""
    from opteryx_access import can_perform_action
    from opteryx_access import fieldnote_resource

    return can_perform_action(published, fieldnote_resource(workspace, name), "READ", identity=None)


def _require_fieldnote_read(db, workspace: str, name: str, identity: Optional[str]) -> None:
    """`_require_read`, or the fieldnote is published - see the module docstring."""
    if (
        WORKSPACE_NAME.match(workspace)
        and FIELDNOTE_NAME.match(name)
        and _is_published(_published(db, workspace), workspace, name)
    ):
        return
    _require_read(db, workspace, identity)


def _may_write(db, workspace: str, identity: Optional[str]) -> bool:
    if not identity:
        return False
    from opteryx_access import can_perform_workspace_action
    from opteryx_access import implicit_grants
    from opteryx_access.patterns import normalize

    me = normalize(identity)
    grants = list(implicit_grants(identity))
    grants += [
        policy.as_grant()
        for policy in policies_for(db, workspace)
        if normalize(policy.principal) in (me, WILDCARD_PRINCIPAL)
    ]
    try:
        return can_perform_workspace_action(grants, workspace, "WRITE")
    except Exception as exc:
        logger.debug(f"Failed to check fieldnote write access on {workspace!r}: {exc}")
        return False


# ---------------------------------------------------------------------------
# The stored document
# ---------------------------------------------------------------------------


def _items(db, workspace: str):
    return db.collection(workspace).document(FIELDNOTES_DOC).collection(ITEMS_SUBCOLLECTION)


def _starred(db, workspace: str):
    return db.collection(workspace).document(FIELDNOTES_DOC).collection(STARRED_SUBCOLLECTION)


def _principal(identity: str) -> str:
    from opteryx_access.patterns import normalize

    principal = normalize(identity)
    if principal == WILDCARD_PRINCIPAL:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="the wildcard principal can't star a fieldnote",
        )
    return principal


def reads_of(document: Dict[str, Any]) -> list:
    """The datasets a fieldnote's query cells name, as `collection.table`.

    Assumes `_validate` has passed (every query cell's dataset is
    `collection/table`)."""
    return sorted(
        {
            cell["dataset"].replace("/", ".")
            for cell in document["cells"]
            if cell.get("type") == "query"
        }
    )


def _bad(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _validate(document: Dict[str, Any]) -> str:
    """The envelope checks; returns the definition as JSON text.

    Deliberately shallow. What a cell's fields MEAN is the runtime's to
    decide, and it validates them on load; a second copy of those rules here
    would only drift. These are the checks that protect storage and readers:
    size, shape, and that nothing names code or files outside the site's own.
    """
    cells = document.get("cells")
    if not isinstance(cells, list):
        raise _bad("a fieldnote needs a list of cells")
    if len(cells) > MAX_CELLS:
        raise _bad(f"a fieldnote can hold at most {MAX_CELLS} cells")
    for key in ("title", "description"):
        if key in document and not isinstance(document[key], str):
            raise _bad(f"{key} must be text")
    seen = set()
    for cell in cells:
        if not isinstance(cell, dict) or cell.get("type") not in CELL_TYPES:
            raise _bad("every cell needs a known type")
        if cell["type"] == "row":
            continue
        cell_id = cell.get("id")
        if not isinstance(cell_id, str) or not CELL_ID.match(cell_id):
            raise _bad("every cell needs an id of lower case letters, digits and _")
        if cell_id in seen:
            raise _bad(f"two cells are called {cell_id}")
        seen.add(cell_id)
        if cell["type"] == "js" and not JS_MODULE.match(str(cell.get("module", ""))):
            raise _bad(f"{cell_id}: module must be a path like cve-trends/graph.js")
        if cell["type"] == "data" and "file" in cell and not DATA_FILE.match(str(cell["file"])):
            raise _bad(f"{cell_id}: file must be a path like global-news/fips.json")
        if cell["type"] == "query" and not DATASET.match(str(cell.get("dataset", ""))):
            raise _bad(f"{cell_id}: dataset must be collection/table, like security/epss")
    text = json.dumps(document, separators=(",", ":"), ensure_ascii=False)
    if len(text.encode("utf-8")) > MAX_DEFINITION_BYTES:
        raise _bad(f"a fieldnote can be at most {MAX_DEFINITION_BYTES // 1024} KB")
    return text


def _millis(value) -> Optional[int]:
    try:
        return int(value.timestamp() * 1000)
    except Exception:
        return None


def _summary(name: str, data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": name,
        "title": data.get("title") or name,
        "description": data.get("description") or "",
        "updated_at": _millis(data.get("updated_at")),
        "updated_by": data.get("updated_by"),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


FIELDNOTES_PATH = "/v1/workspaces/{workspace}/fieldnotes"
DEPRECATED_PATH = "/v1/workspaces/{workspace}/notebooks"


def _mark_deprecated(response: Response, workspace: str) -> None:
    """Headers on every response from the old `/notebooks` path."""
    response.headers["Deprecation"] = "true"
    response.headers["Link"] = f'</v1/workspaces/{workspace}/fieldnotes>; rel="successor-version"'


def _listing(workspace: str, claims: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    identity = _identity(claims)
    db = _catalogs_db()
    try:
        _require_read(db, workspace, identity)
    except HTTPException:
        # Not a reader of the workspace: the published fieldnotes only, and
        # the same refusal as before when there are none, so an unpublished
        # workspace answers exactly as it always did.
        published = _published(db, workspace)
        fieldnotes = [
            _summary(doc.id, doc.to_dict() or {})
            for doc in _items(db, workspace).stream()
            if _is_published(published, workspace, doc.id)
        ]
        if not fieldnotes:
            raise
        fieldnotes.sort(key=lambda n: n["name"])
        return {"workspace": workspace, "fieldnotes": fieldnotes, "can_edit": False}
    fieldnotes = [_summary(doc.id, doc.to_dict() or {}) for doc in _items(db, workspace).stream()]
    fieldnotes.sort(key=lambda n: n["name"])
    return {
        "workspace": workspace,
        "fieldnotes": fieldnotes,
        "can_edit": _may_write(db, workspace, identity),
    }


@router.get(FIELDNOTES_PATH)
def list_fieldnotes(
    workspace: str,
    claims: Optional[Dict[str, Any]] = Depends(optional_bearer_token),
) -> Dict[str, Any]:
    """The fieldnotes in `workspace`, by name. No definitions."""
    return _listing(workspace, claims)


@router.get(
    DEPRECATED_PATH,
    summary="List Fieldnotes (old /notebooks path)",
    deprecated=True,
    dependencies=[Depends(_mark_deprecated)],
)
def list_notebooks(
    workspace: str,
    claims: Optional[Dict[str, Any]] = Depends(optional_bearer_token),
) -> Dict[str, Any]:
    """Deprecated: use `GET /v1/workspaces/{workspace}/fieldnotes`.

    The same listing under its old key, `notebooks`."""
    listing = _listing(workspace, claims)
    listing["notebooks"] = listing.pop("fieldnotes")
    return listing


@router.get(
    DEPRECATED_PATH + "/{name}",
    summary="Get Fieldnote (old /notebooks path)",
    deprecated=True,
    dependencies=[Depends(_mark_deprecated)],
)
@router.get(FIELDNOTES_PATH + "/{name}")
def get_fieldnote(
    workspace: str,
    name: str,
    claims: Optional[Dict[str, Any]] = Depends(optional_bearer_token),
) -> Dict[str, Any]:
    """One fieldnote's definition."""
    identity = _identity(claims)
    db = _catalogs_db()
    _require_fieldnote_read(db, workspace, name, identity)
    if not FIELDNOTE_NAME.match(name):
        raise _not_found()
    snap = _items(db, workspace).document(name).get()
    if not snap.exists:
        raise _not_found()
    data = snap.to_dict() or {}
    try:
        document = json.loads(data.get("definition") or "")
    except ValueError:
        logger.warning(f"Fieldnote {workspace}/{name} holds an unreadable definition")
        raise _not_found()
    return {
        **_summary(name, data),
        "workspace": workspace,
        "document": document,
        "can_edit": _may_write(db, workspace, identity),
    }


@router.put(
    DEPRECATED_PATH + "/{name}",
    summary="Put Fieldnote (old /notebooks path)",
    deprecated=True,
    dependencies=[Depends(_mark_deprecated)],
)
@router.put(FIELDNOTES_PATH + "/{name}")
def put_fieldnote(
    workspace: str,
    name: str,
    body: FieldnoteBody,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Dict[str, Any]:
    """Create or replace a fieldnote."""
    identity = _identity(claims)
    db = _catalogs_db()
    _require_read(db, workspace, identity)
    if not _may_write(db, workspace, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="saving a fieldnote needs write access to the whole workspace",
        )
    if not FIELDNOTE_NAME.match(name):
        raise _bad("a fieldnote's name is lower case letters, digits, - and _ (and not 'new')")
    definition = _validate(body.document)

    ref = _items(db, workspace).document(name)
    fields = {
        "definition": definition,
        "title": str(body.document.get("title") or "")[:200],
        "description": str(body.document.get("description") or "")[:1000],
        "reads": reads_of(body.document),
        "updated_at": firestore.SERVER_TIMESTAMP,
        "updated_by": identity,
    }
    if not ref.get().exists:
        fields["created_at"] = firestore.SERVER_TIMESTAMP
        fields["created_by"] = identity
    ref.set(fields, merge=True)
    logger.info(f"Fieldnote saved: {workspace}/{name} by {identity}")
    return {"workspace": workspace, "name": name, "saved": True}


@router.delete(
    DEPRECATED_PATH + "/{name}",
    summary="Delete Fieldnote (old /notebooks path)",
    status_code=status.HTTP_204_NO_CONTENT,
    deprecated=True,
    dependencies=[Depends(_mark_deprecated)],
)
@router.delete(FIELDNOTES_PATH + "/{name}", status_code=status.HTTP_204_NO_CONTENT)
def delete_fieldnote(
    workspace: str,
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> None:
    """Delete a fieldnote. Idempotent."""
    identity = _identity(claims)
    db = _catalogs_db()
    _require_read(db, workspace, identity)
    if not _may_write(db, workspace, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="deleting a fieldnote needs write access to the whole workspace",
        )
    if not FIELDNOTE_NAME.match(name):
        raise _not_found()
    _items(db, workspace).document(name).delete()
    _unstar_everywhere(db, workspace, name)
    logger.info(f"Fieldnote deleted: {workspace}/{name} by {identity}")


def _unstar_everywhere(db, workspace: str, name: str) -> None:
    for snap in _starred(db, workspace).stream():
        names = list((snap.to_dict() or {}).get("names") or [])
        if name in names:
            names.remove(name)
            if names:
                snap.reference.set({"names": names})
            else:
                snap.reference.delete()


def _set_star(workspace: str, name: str, claims: Dict[str, Any], starred: bool) -> None:
    identity = _identity(claims)
    db = _catalogs_db()
    _require_read(db, workspace, identity)
    if not FIELDNOTE_NAME.match(name) or not _items(db, workspace).document(name).get().exists:
        raise _not_found()
    ref = _starred(db, workspace).document(_principal(identity))
    snap = ref.get()
    names = set((snap.to_dict() or {}).get("names") or []) if snap.exists else set()
    if starred:
        names.add(name)
    else:
        names.discard(name)
    if names:
        ref.set({"names": sorted(names)})
    elif snap.exists:
        ref.delete()


@router.put(FIELDNOTES_PATH + "/{name}/favourite", status_code=status.HTTP_204_NO_CONTENT)
def star_fieldnote(
    workspace: str,
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> None:
    """Star a fieldnote, for the caller. Idempotent.

    The read is the odata service document's (`starred` on each entry of
    `Custom.Fieldnotes`); this and DELETE are the only write path."""
    _set_star(workspace, name, claims, True)


@router.delete(FIELDNOTES_PATH + "/{name}/favourite", status_code=status.HTTP_204_NO_CONTENT)
def unstar_fieldnote(
    workspace: str,
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> None:
    """Unstar a fieldnote, for the caller. Idempotent."""
    _set_star(workspace, name, claims, False)


__all__ = ["router"]
