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
Read (open / list) is decided PER FIELDNOTE, by `_may_read_fieldnote`; a
caller may read one when either holds:

    granted         READ on the fieldnote itself, `{workspace}.fieldnotes.
                    {name}` (`opteryx_access.fieldnote_resource`) - matched
                    by `{workspace}.fieldnotes.*` and `{workspace}.*` too. To
                    the principal `anonymous` it PUBLISHES the fieldnote:
                    anyone, signed in or not, opens it, and nothing else in
                    the workspace. `public`'s are open this way: its
                    `anonymous` reader policy covers `public.*`.
    reads           signed in, and the caller's OWN grants (their policies,
                    wildcard ones, implicit ones - never those issued to
                    `anonymous`) let them READ every dataset the fieldnote
                    `reads`. One that records no reads needs READ over the
                    whole workspace.

So publishing a table never publishes a fieldnote that reads it, to anyone,
and a narrow grant opens only the fieldnotes over what it covers. It used to
be "anyone who can READ the workspace, however narrowly": a reader of one
collection opened every fieldnote in the workspace, whatever it read.
odata.opteryx lists fieldnotes on the service document by this same rule.

The DATA a fieldnote shows is still decided by odata.opteryx per table, with
the reader's own token, so opening a definition never reads a row.

Write / delete:   a caller whose grant covers the WHOLE workspace with a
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

── Two people saving at once, and undoing a save ───────────────────────────
A fieldnote's `version` names its content: a digest of the stored definition,
so every item has one, whenever it was saved. A save may say which version it
was made from (`base_version`); if that is no longer the current one the save
is a 409 and nothing is written. The check and the write are one transaction.
A save that names none replaces whatever is there, as saves always did.

Either way the definition it replaces is kept, on the item, as `history`:
newest first, compressed, up to MAX_HISTORY versions and MAX_HISTORY_BYTES.
It is a field and not a subcollection so that it goes wherever the item goes:
opteryx_catalog clears `$fieldnotes/items` when a workspace is dropped, and a
subcollection would be left behind for the next workspace of that name.
Deleting a fieldnote deletes its history.

`…/{name}/history` lists the kept versions and `…/history/{version}` returns
one; saving that document again is the undo. Both need the right to save, not
just to read: an earlier version may hold what an editor took out on purpose.

── Formerly "notebooks" (mabel-dev/opteryx.app#573) ────────────────────────
Renamed so nobody expects Jupyter. `/v1/workspaces/{workspace}/notebooks[/…]`
is still served, marked deprecated (OpenAPI `deprecated`, a `Deprecation`
header and a `Link` to the successor), with the same behaviour and the old
listing key `notebooks`. Storage moved from `$notebooks` to `$fieldnotes`;
scripts/move_notebooks_to_fieldnotes.py copies the old documents across.
"""

import hashlib
import json
import re
import zlib
from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from fastapi import HTTPException
from fastapi import Response
from fastapi import status
from google.api_core.exceptions import Aborted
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

WORKSPACE_NAME = re.compile(r"^[a-z0-9_]{1,64}$")
# `new` is the designer's address for a fieldnote that does not exist yet.
FIELDNOTE_NAME = re.compile(r"^(?!new$)[a-z0-9][a-z0-9_-]{0,63}$")
CELL_ID = re.compile(r"^[a-z][a-z0-9_]*$")
JS_MODULE = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+\.js$")
DATA_FILE = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+\.json$")
# A query cell's dataset, in its own workspace: `collection/table`.
DATASET = re.compile(r"^[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")
# `finding`: a sentence picked and filled from a row (fieldnotes' format.js).
CELL_TYPES = frozenset({"markdown", "input", "query", "transform", "chart", "row", "data", "js", "finding"})
MAX_DEFINITION_BYTES = 256 * 1024
MAX_CELLS = 400
# A Firestore document holds 1 MiB: the definition and this much history fit,
# and one version of the largest definition always does.
MAX_HISTORY = 50
MAX_HISTORY_BYTES = 400 * 1024


class FieldnoteBody(BaseModel):
    document: Dict[str, Any]
    # The `version` this was edited from; the save is refused if it has moved.
    base_version: Optional[str] = None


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
    """Whether a caller with no identity reads `workspace` through an implicit
    grant (today: none - `demo` was the one, and is dropped).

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

    Read from the same stored policies as every other check here; `[]` for a
    reserved workspace and, as `policies_for` fails closed, when they cannot
    be read."""
    from opteryx_access import ANONYMOUS_PRINCIPAL
    from opteryx_access.patterns import normalize

    return [
        policy.as_grant()
        for policy in policies_for(db, workspace)
        if normalize(policy.principal) == ANONYMOUS_PRINCIPAL
    ]


def _own_grants(db, workspace: str, identity: Optional[str]) -> list:
    """The grants `identity` holds in `workspace` in its own right: implicit,
    its own policies and wildcard-principal ones. Never those issued to
    `anonymous` - see `_may_read_fieldnote`. `[]` with no identity."""
    if not identity:
        return []
    from opteryx_access import implicit_grants
    from opteryx_access.patterns import normalize

    me = normalize(identity)
    return list(implicit_grants(identity)) + [
        policy.as_grant()
        for policy in policies_for(db, workspace)
        if normalize(policy.principal) in (me, WILDCARD_PRINCIPAL)
    ]


def _may_read_fieldnote(
    workspace: str,
    name: str,
    reads: list,
    identity: Optional[str],
    published: list,
    own: list,
) -> bool:
    """THE read decision for one fieldnote - see the module docstring.

    `published` is `_published(db, workspace)`, `own` is `_own_grants(...)`;
    both taken rather than read so a listing pays for one read of each.
    DECIDED BY `opteryx_access`, so the reader-only cap on `anonymous`, the
    implicit grants and every pattern rule are the engine's own."""
    from opteryx_access import can_perform_action
    from opteryx_access import can_perform_workspace_action
    from opteryx_access import fieldnote_resource

    resource = fieldnote_resource(workspace, name)
    try:
        # Published (asked as the anonymous caller).
        if can_perform_action(published, resource, "READ", identity=None):
            return True
        if not identity:
            return False
        if can_perform_action(own, resource, "READ", identity=identity):
            return True
        if reads:
            return all(
                can_perform_action(own, f"{workspace}.{dataset}", "READ", identity=identity)
                for dataset in reads
            )
        return can_perform_workspace_action(own, workspace, "READ")
    except Exception as exc:
        logger.debug(f"Failed to check fieldnote read access on {workspace}/{name}: {exc}")
        return False


def _workspace_refusal(db, workspace: str, identity: Optional[str]) -> Optional[HTTPException]:
    """`_require_read`'s refusal, or None for a reader of the workspace.

    Not a permission to open its fieldnotes any more: it decides only which
    refusal a caller gets (401 to sign in, or 404), and whether the workspace
    is real for a signed-in caller."""
    try:
        _require_read(db, workspace, identity)
    except HTTPException as exc:
        return exc
    return None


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


def version_of(definition: Optional[str]) -> str:
    """What a stored definition is called: a digest of its text."""
    return hashlib.sha256((definition or "").encode("utf-8")).hexdigest()[:16]


def _with_previous(data: Dict[str, Any]) -> list:
    """The item's history with its current definition put at the front."""
    previous = {
        "version": version_of(data.get("definition")),
        "definition": zlib.compress((data.get("definition") or "").encode("utf-8"), 9),
        "title": data.get("title"),
        "saved_at": data.get("updated_at"),
        "saved_by": data.get("updated_by"),
    }
    kept, size = [], 0
    for entry in [previous, *(data.get("history") or [])][:MAX_HISTORY]:
        size += len(entry["definition"])
        if size > MAX_HISTORY_BYTES:
            break
        kept.append(entry)
    return kept


@firestore.transactional
def _commit_save(transaction, ref, fields: Dict[str, Any], base_version: Optional[str], who: str):
    """Write one save, unless the fieldnote is no longer `base_version`.

    Re-run by the decorator if the item moves before it commits, so of two
    saves made from one version the second is refused, never lost."""
    snap = ref.get(transaction=transaction)
    data = (snap.to_dict() or {}) if snap.exists else {}
    current = version_of(data.get("definition")) if snap.exists else None
    if base_version is not None and base_version != current:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "conflict",
                "message": "this fieldnote has changed since it was read; read it again and redo the edit",
                "version": current,
                "updated_at": _millis(data.get("updated_at")),
                "updated_by": data.get("updated_by"),
            },
        )
    fields = dict(fields)
    if not snap.exists:
        fields["created_at"] = firestore.SERVER_TIMESTAMP
        fields["created_by"] = who
    elif current != version_of(fields["definition"]):
        fields["history"] = _with_previous(data)
    transaction.set(ref, fields, merge=True)
    return current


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
    if not WORKSPACE_NAME.match(workspace):
        raise _not_found()
    refusal = _workspace_refusal(db, workspace, identity)
    published = _published(db, workspace)
    own = _own_grants(db, workspace, identity)
    fieldnotes = []
    for doc in _items(db, workspace).stream():
        data = doc.to_dict() or {}
        if _may_read_fieldnote(workspace, doc.id, data.get("reads") or [], identity, published, own):
            fieldnotes.append(_summary(doc.id, data))
    # A caller who reads nothing here, and opens none of its fieldnotes, is
    # refused exactly as before, so an unpublished workspace answers as it
    # always did.
    if refusal is not None and not fieldnotes:
        raise refusal
    fieldnotes.sort(key=lambda n: n["name"])
    return {
        "workspace": workspace,
        "fieldnotes": fieldnotes,
        "can_edit": refusal is None and _may_write(db, workspace, identity),
    }


@router.get(FIELDNOTES_PATH, openapi_extra={"x-auth-optional": True})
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
    openapi_extra={"x-auth-optional": True},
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
    openapi_extra={"x-auth-optional": True},
    dependencies=[Depends(_mark_deprecated)],
)
@router.get(FIELDNOTES_PATH + "/{name}", openapi_extra={"x-auth-optional": True})
def get_fieldnote(
    workspace: str,
    name: str,
    claims: Optional[Dict[str, Any]] = Depends(optional_bearer_token),
) -> Dict[str, Any]:
    """One fieldnote's definition."""
    identity = _identity(claims)
    db = _catalogs_db()
    if not WORKSPACE_NAME.match(workspace):
        raise _not_found()
    # One answer for a fieldnote that is missing and one the caller may not
    # open: 401 to an anonymous caller of a workspace that needs sign-in,
    # otherwise 404.
    refusal = _workspace_refusal(db, workspace, identity) or _not_found()
    if not FIELDNOTE_NAME.match(name):
        raise refusal
    snap = _items(db, workspace).document(name).get()
    if not snap.exists:
        raise refusal
    data = snap.to_dict() or {}
    if not _may_read_fieldnote(
        workspace,
        name,
        data.get("reads") or [],
        identity,
        _published(db, workspace),
        _own_grants(db, workspace, identity),
    ):
        raise refusal
    try:
        document = json.loads(data.get("definition") or "")
    except ValueError:
        logger.warning(f"Fieldnote {workspace}/{name} holds an unreadable definition")
        raise _not_found()
    return {
        **_summary(name, data),
        "workspace": workspace,
        "version": version_of(data.get("definition")),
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
    """Create or replace a fieldnote.

    With `base_version` (the `version` it was read as), a 409 if it has
    changed since. What a save replaces is kept: see its history."""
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
    try:
        previous = _commit_save(db.transaction(), ref, fields, body.base_version, identity)
    except ValueError as exc:
        # The decorator's way of giving up after repeated aborts.
        if not isinstance(exc.__cause__, Aborted):
            raise
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="this fieldnote was being saved by another request at the same time; retry",
        ) from exc
    version = version_of(definition)
    logger.info(f"Fieldnote saved: {workspace}/{name} {previous} -> {version} by {identity}")
    return {
        "workspace": workspace,
        "name": name,
        "saved": True,
        "version": version,
        "previous_version": previous,
    }


def _history(workspace: str, name: str, claims: Dict[str, Any]) -> list:
    """The kept versions of one fieldnote, for a caller who may save it."""
    identity = _identity(claims)
    db = _catalogs_db()
    _require_read(db, workspace, identity)
    if not _may_write(db, workspace, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="a fieldnote's history needs write access to the whole workspace",
        )
    if not FIELDNOTE_NAME.match(name):
        raise _not_found()
    snap = _items(db, workspace).document(name).get()
    if not snap.exists:
        raise _not_found()
    return (snap.to_dict() or {}).get("history") or []


def _version_summary(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "version": entry["version"],
        "title": entry.get("title"),
        "saved_at": _millis(entry.get("saved_at")),
        "saved_by": entry.get("saved_by"),
    }


@router.get(FIELDNOTES_PATH + "/{name}/history")
def list_fieldnote_history(
    workspace: str,
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Dict[str, Any]:
    """The versions of a fieldnote that later saves replaced, newest first."""
    versions = [_version_summary(entry) for entry in _history(workspace, name, claims)]
    return {"workspace": workspace, "name": name, "versions": versions}


@router.get(FIELDNOTES_PATH + "/{name}/history/{version}")
def get_fieldnote_version(
    workspace: str,
    name: str,
    version: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Dict[str, Any]:
    """One earlier version's definition. Save it again to go back to it."""
    for entry in _history(workspace, name, claims):
        if entry["version"] == version:
            return {
                "workspace": workspace,
                "name": name,
                **_version_summary(entry),
                "document": json.loads(zlib.decompress(entry["definition"]).decode("utf-8")),
            }
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND, detail="that version of the fieldnote is not kept"
    )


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
    logger.info(f"Fieldnote deleted: {workspace}/{name} by {identity}")


__all__ = ["router"]
