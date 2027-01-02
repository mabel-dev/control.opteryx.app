"""Workspace catalog-binding endpoints.

`GET/PUT/DELETE /v1/workspaces/{name}/catalog` - which catalog service backs
a workspace, per opteryx-catalog's WORKSPACE_CATALOG_RESOLUTION.md (§6; this
module is its Phase 5). The binding itself lives on the workspace's
`$properties` doc in the `catalogs` Firestore database, written through
`opteryx_catalog.binding`; these routes own the authorization and the
credential encryption that the library deliberately does not.

`POST /v1/workspaces/{name}/catalog/sync` (Phase 6) is the other half: it
re-lists the workspace's external catalog and projects the result into
Firestore as stub dataset documents, so a bound workspace's tables are
visible to listing surfaces (odata.opteryx's service document, and the
Studio's dataset tree through it). Queries and permissions never consult
those stubs - only listing does, so staleness costs visibility and nothing
else.

**Nothing may auto-trigger the sync.** Not on page load, not after a binding
write, not on a listing miss. It re-lists every namespace in a customer's
catalog and their provider may bill them for it, so the only automatic
behaviour permitted anywhere is *stating the age* of the last run (which is
what `listing_synced_at_ms`/`listing_count` on the GET exist for). Code that
sees a stale-looking listing may recommend a refresh; it must not call one.

`POST /v1/catalog-connections/test` and `POST /v1/workspaces/{name}/catalog/test`
answer "can Opteryx actually reach this catalog", the first BEFORE a workspace
exists (because the catalog choice is permanent, so the answer has to arrive
while the decision is still reversible) and the second for a workspace that
already has a binding. Both make this service issue an outbound request to a
user-supplied address; every network rule for that lives in
`app.catalog_probe`, and every failure comes back as a code from a closed set,
never as upstream text - a REST catalog can echo a bearer token into an error
body.

With a stored credential, an Iceberg test also opens one table and reads the start of one
of its files, when they are read with a credential of the customer's: listing a catalog
does not show that its files can be read. `files_checked` says whether it did. Reading a
file needs `OPTERYX_ICEBERG_RESERVED_BUCKETS` set here, as it is for the engine.

An Iceberg workspace has a Google service account of its own, made when its catalog is
bound (`app.workspace_google_accounts`). The engine opens a Google catalog and `gs://`
files as that account, and so do these tests, so what they say holds for queries too. The
customer can only grant the account access once it exists, so the workspace comes first:
it is `pending` until a test of its saved settings passes. That is reported, not enforced.

An ambient Firestore test is reported `conclusive: false`: control and the worker run as
DIFFERENT service accounts, so a green tick here proves the address and reachability but
says nothing about whether the engine's identity may read the database.

Tiering follows one rule: the tier is set by whether the request carries a
secret. PUT and the draft test carry a plaintext credential, so they are
owner-tier and account-member-tier respectively - the draft one has no
workspace to be an owner of, and its tier is the set of people who could
create one anyway. DELETE redefines where data comes from, so owner-only. GET,
sync and the saved test carry nothing - sync's and the saved test's bodies are
empty by design - so all three are owner-or-admin, letting an admin diagnose a
workspace without being able to change it.

Preconditions on PUT, in order: bearer token; the workspace exists in
governance (`workspaces/{name}`) WITH an owner member - an unowned workspace
is not queryable and cannot be bound (decided; enforcing at bind time is
sufficient because query-time access is already gated by access policies,
which only exist through the owned-workspace genesis flow); the caller is one
of those owners (binding writes can carry credentials and redefine where a
workspace's data comes from - the same trust grant the external-tables plan
put at owner tier); the kind is a KNOWN name. Binding management is API-only
by decision: there is no `ALTER WORKSPACE ... SET CATALOG` SQL verb, because
a binding write can carry a secret and secrets in query text end up wherever
query text goes.

Secret handling: a raw secret exists in memory only between request parsing
and the `encrypt_secret` call - it is never logged (AuditMiddleware logs
method/path/status only; nothing in this module logs any part of the request
body) and never persisted; only the ciphertext reaches the catalog library.
tests/test_workspace_catalog_endpoints.py holds this with a log-capture test.

Follows the same conventions as `workspaces.py`: full paths inline, plain
dict returns, Pydantic models only for request bodies, auth helpers kept
local to the module.
"""

import copy
import datetime
import itertools
import json
import threading
import time
from collections import deque
from typing import Any
from typing import Dict
from typing import NamedTuple
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import member_is_person
from app.catalog_probe import PROBE_TIMEOUT_SECONDS
from app.catalog_probe import FilesUnreadable
from app.catalog_probe import assert_safe_host
from app.catalog_probe import probe
from app.postgres_flavour import COCKROACHDB
from app.postgres_flavour import label_for as server_label_for
from app.postgres_flavour import read_server_identity
from app.postgres_dsn import InvalidDSN
from app.postgres_dsn import expand as expand_postgres_dsn
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.routes.v1.access import IMPLICIT_WORKSPACES as _access_implicit_workspaces
from app.routes.v1.access import can_read_workspace
from app.routes.v1.catalog_kinds import AUTH_MODES_BY_KIND
from app.routes.v1.catalog_kinds import HOUSE_KINDS
from app.routes.v1.catalog_kinds import KNOWN_CATALOG_KINDS
from app import workspace_google_accounts
from app.workspaces import CATALOG_RESERVED_MARKER
from app.workspaces import CONNECTION_PENDING_PROPERTY
from app.workspaces import _catalog_database
from app.workspaces import read_catalog_properties
from app.workspaces import set_connection_pending

logger = get_logger()

router = APIRouter(tags=["Workspace Catalog"])

# The kind NAMES this deployment accepts - DERIVED from the descriptor in
# catalog_kinds.py rather than written twice, so the names this validates and
# the names the create form renders cannot disagree. Names only: the mapping
# from a name to connector/catalog classes lives in the worker's own allowlist
# (worker.opteryx/app/catalog_resolver.py) and never in a registry value.

# Workspaces whose catalog is a CONSTANT, not a lookup.
#
# `opteryx_access.RESERVED_WORKSPACES` is the single declaration of these, and
# `validate_pattern` refuses to write a policy naming one - so their
# `$policies/access` collection is empty BY CONSTRUCTION and every
# grant-reading authority check answers "no" for every caller, forever. Their
# real permissions are the library's `implicit_grants`: every signed-in
# identity reads `samples`, each identity owns its own
# `personal.<identity>.*`, and `demo` (dropped, the name kept) reaches nobody.
#
# They are also Opteryx storage and cannot be anything else - binding one to an
# external catalog is not a thing the product offers - so "what backs this
# workspace?" has a fixed answer that needs no store consulted and no authority
# resolved. Deriving the set from the library rather than restating it keeps
# the one place that decides what is reserved.
IMPLICIT_WORKSPACES = _access_implicit_workspaces

# The whole of that answer. Byte-identical to what the route returns for any
# other unbound workspace, so a client needs no special case for these names.
NATIVE_BINDING_KIND = "native"

AUTH_MODES = ("ambient", "stored")

# Full CryptoKey resource name used to wrap stored credentials. Unset means
# this deployment cannot accept `mode: "stored"` bindings at all.
CATALOG_KMS_KEY_CONFIG = "CATALOG_KMS_KEY"


class CatalogAuthRequest(BaseModel):
    mode: str = "ambient"
    # the RAW secret; in memory only until encrypt_secret, never logged or
    # persisted (see module docstring)
    secret: Optional[str] = None
    inject_as: Optional[str] = None


class CatalogBindingRequest(BaseModel):
    kind: str
    config: Dict[str, Any] = {}
    auth: CatalogAuthRequest = CatalogAuthRequest()
    preserve_sql_case: bool = False


class CatalogTestRequest(BaseModel):
    """A draft binding to test. Carries the RAW secret for a stored-mode test,
    under exactly the discipline the module docstring sets out: it exists in
    memory for the length of one probe, is never persisted, and is never
    logged - not in the audit line, not in an error, not in a result."""

    kind: str
    config: Dict[str, Any] = {}
    auth: CatalogAuthRequest = CatalogAuthRequest()
    # The workspace being edited: its Google account is used, and with no secret typed, the
    # one it has saved.
    workspace: Optional[str] = None


# ---------------------------------------------------------------------------
# Lazy library access. control.opteryx's installed opteryx-catalog may
# pre-date the binding module (it ships with the same release train as this
# route); importing lazily keeps app startup working either way, and turns a
# too-old library into a clean 501 instead of an import-time crash. Tests
# monkeypatch these two accessors.
# ---------------------------------------------------------------------------


def _binding_lib():
    try:
        from opteryx_catalog import binding
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="catalog bindings need an opteryx-catalog release that ships "
            "opteryx_catalog.binding",
        ) from exc
    return binding


def _kms_lib():
    try:
        from opteryx_catalog.security import kms
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="stored credentials need opteryx-catalog[kms] installed",
        ) from exc
    return kms


def _stub_lib():
    try:
        from opteryx_catalog import stub_projection
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing the dataset list needs an opteryx-catalog release that "
            "ships opteryx_catalog.stub_projection",
        ) from exc
    return stub_projection


def _iceberg_metastore_class():
    """`IcebergMetastore`, or a 501 saying which deployment piece is missing.

    This is the one place control.opteryx talks to an external catalog, and it
    is why opteryx-iceberg (and pyiceberg through it) is in this service's
    dependency set - a decision recorded in WORKSPACE_CATALOG_RESOLUTION_PLAN.md
    Phase 6. A deployment without it still serves every binding route; only
    the refresh answers 501, in the words the UI renders verbatim.
    """
    try:
        from opteryx_iceberg import IcebergMetastore
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing the dataset list needs opteryx-iceberg installed here",
        ) from exc
    return IcebergMetastore


def _refuse_aws_secret_in_config(config: dict) -> None:
    """400 for an AWS secret sent as a setting. Settings are stored as they are and shown
    to the workspace's owners; only `auth.secret` is encrypted."""
    aws = config.get("aws")
    if isinstance(aws, dict) and "secret-access-key" in aws:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="send the AWS secret access key as `auth.secret`, with `auth.inject_as` "
            "set to `aws.secret-access-key`, not in `config`",
        )


def _refuse_unsupported_iceberg_config(body: CatalogBindingRequest) -> None:
    """400 for an Iceberg binding that IcebergMetastore would refuse to open.

    IcebergMetastore runs `check_tenant_properties` on every construction, so a
    binding outside its allow-list could be saved and then fail at the first
    query, far from the request that wrote it. This runs the same check at write
    time instead. A stored credential is checked at the key it will be injected
    at, with a stand-in value: a credential delivered as, say, a header the
    allow-list does not name is refused here too. `preserve_sql_case` is refused
    as well: the engine never applies it to an Iceberg catalog. So is `access`:
    whether Opteryx may write is the workspace's `writes` property, and a second copy
    here could disagree with it.
    """
    if body.kind != "iceberg":
        return
    # The engine does not hand this flag to an Iceberg catalog (opteryx-iceberg
    # would refuse it), so storing it would promise a behaviour nothing provides.
    if body.preserve_sql_case:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="preserve_sql_case is not supported for an Iceberg catalog",
        )
    _refuse_aws_secret_in_config(body.config)
    from opteryx_iceberg import check_tenant_properties

    properties = copy.deepcopy(_normalized_config(body.kind, body.config))
    if body.auth.mode == "stored" and body.auth.inject_as:
        _inject(properties, body.auth.inject_as, "stored-credential")
    if "access" in properties:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="`access` is not a catalog setting. A workspace owner allows or refuses "
            "writes with ALTER WORKSPACE <workspace> SET writes TO ON|OFF",
        )
    # IcebergMetastore's own default for an absent catalog_type.
    catalog_type = properties.pop("catalog_type", "rest")
    try:
        check_tenant_properties(catalog_type, properties)
    except ValueError as exc:
        # Its messages name keys and the allowed shapes, never a config value.
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


def _may_use_google_account(kind: str, config: dict) -> bool:
    """Whether the engine may open this catalog, or its files, as the workspace's Google
    account. One on AWS is opened with the customer's key alone."""
    return kind == "iceberg" and not config.get("aws")


def _google_account(name: str) -> Optional[str]:
    """The Google service account recorded for the workspace `name`."""
    properties = read_catalog_properties(name) or {}
    return properties.get(_binding_lib().GOOGLE_SERVICE_ACCOUNT_PROPERTY)


def _ensure_google_account(name: str, kind: str, config: dict) -> None:
    """Make the workspace's account, if its catalog may use one and it has none.

    Called before the binding is written, so none is saved that could not be opened.
    """
    if not _may_use_google_account(kind, config) or _google_account(name):
        return
    try:
        email = workspace_google_accounts.create(name)
    except workspace_google_accounts.AccountsNotConfigured as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Iceberg catalogs are not enabled on this deployment ({exc})",
        ) from exc
    except Exception as exc:
        logger.exception(f"could not make a Google service account for workspace {name}")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Google did not make a service account for this workspace. Nothing was "
            "saved; try again.",
        ) from exc
    set_connection_pending(name, True)
    _binding_lib().set_google_service_account(_catalogs_db(), name, email)
    logger.audit(
        {"event": "workspace.google_account_created", "workspace": name, "account": email}
    )


# ---------------------------------------------------------------------------
# Local auth helpers (mirrors workspaces.py's private helpers - kept local
# rather than shared to match this repo's per-route-module convention).
# ---------------------------------------------------------------------------


def _get_workspace_or_404(db, name: str) -> dict:
    """The workspace's `$properties` document, or 404.

    `$properties` is what makes a workspace exist - `OpteryxCatalog` gates
    construction on it, DROP WORKSPACE deletes it, and a name is taken by
    holding it. It used to be `workspaces/{name}` in this service's own
    database, which is a BILLING record: written only by `PUT /v1/workspaces`,
    so every workspace made any other way (a test workspace bound by hand, for
    one) was refused here as "not found" while being real, bound and queryable.
    Whether a workspace bills to anyone has no bearing on whether its catalog
    can be read, and an unbilled workspace is a legitimate one.

    A reservation reads as absent: it is a held name, not a workspace, and it
    has no owner for any route past here to resolve authority against.

    `db` is accepted and unused so the five call sites keep their shape.
    """
    props = read_catalog_properties(name)
    if props is None or props.get(CATALOG_RESERVED_MARKER):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found")
    return props


def _require_workspace_has_owner(name: str) -> None:
    """Refuse to bind a workspace nobody owns.

    From the LIVE grants in `{name}/$policies/access`, not from a `members`
    array written once at creation: an owner revoked since then must not keep
    licensing a bind, and one granted since then must not be refused it. The
    same source `_is_workspace_owner` below already reads, for the same reason.
    """
    from app.routes.v1.access import _workspace_policies

    policies = _workspace_policies(_catalogs_db(), name)
    if not any(p.role == "owner" for p in policies):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="workspace has no owner; an unowned workspace is not queryable and "
            "cannot be bound to a catalog",
        )


# One answer for "no such workspace" and "not yours", so the two cannot be told
# apart. `_get_workspace_or_404` already returns exactly this for a name that does
# not exist; a 403 here would confirm a workspace IS real to anyone holding any
# token, turning these routes into a workspace-name oracle. This follows the
# convention already set out on the workspace-properties route.
_NOT_FOUND_OR_NOT_VISIBLE = "workspace not found, or not visible to this user"


def _is_workspace_owner(name: str, identity: str) -> bool:
    """Whether `identity` holds a LIVE owner grant on workspace `name`.

    Read from `{workspace}/$policies/access` -- the same grants `/v1/access`
    issues and revokes, and the same ones the engine enforces with -- rather than
    from the `members` array on the workspace document.

    That array is written ONCE, when the workspace is created, and no route
    updates it. So it drifts from reality the moment anybody is granted or
    revoked afterwards: a revoked owner kept the ability to rebind this
    workspace's catalog, and a newly granted owner was refused it. Two sources of
    truth for one question, one of which stopped being true immediately.

    The grant must cover the WHOLE workspace (`{name}.*`), not merely exist
    somewhere inside it. Rebinding a catalog redefines where every dataset in the
    workspace comes from, so it is the workspace owner's to do; an owner scoped
    to one collection must not inherit it by holding owner on a narrower pattern.
    That is what `members` meant, and it is what this keeps meaning.
    """
    from app.routes.v1.access import _check_pattern_access

    return _check_pattern_access(_catalogs_db(), name, identity, f"{name}.*")


def _require_workspace_owner(ws: dict, identity: str, name: str) -> None:
    if not _is_workspace_owner(name, identity):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_NOT_FOUND_OR_NOT_VISIBLE,
        )


def _require_owner_or_admin(ws: dict, identity: str, name: str) -> None:
    # `admin` is a billing role, never a workspace one -- `VALID_WORKSPACE_ROLES`
    # has always refused to write it, so matching it here was a dead branch that
    # only made this rule look wider than it is. Owner, same as the rest.
    _require_workspace_owner(ws, identity, name)


def _catalogs_db():
    db = _get_firestore_client(_catalog_database())
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        )
    return db


# ---------------------------------------------------------------------------
# The external catalog, for the dataset-list refresh only
# ---------------------------------------------------------------------------

# How deep a nested external namespace tree is walked. Iceberg namespaces
# nest arbitrarily; a cycle is impossible but a pathological tree is not, and
# every level costs the customer a round trip against their own catalog.
MAX_NAMESPACE_DEPTH = 6


def _inject(config: dict, dotted_path: str, value: str) -> None:
    """Place a decrypted credential at `dotted_path` inside `config`.

    Mirrors worker.opteryx's `catalog_resolver._inject` - the refresh has to
    reach the same catalog the engine reaches, so it builds the handle the
    same way. A path segment colliding with a non-mapping config value is an
    error rather than a silent overwrite.
    """
    parts = dotted_path.split(".")
    node = config
    for part in parts[:-1]:
        step = node.get(part)
        if step is None:
            step = {}
            node[part] = step
        if not isinstance(step, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="this binding's inject-as path does not name a config mapping",
            )
        node = step
    node[parts[-1]] = value


def _keeps_saved_secret(existing, body) -> bool:
    """Whether `body` types no secret and `existing` has one for the same kind and setting."""
    return (
        body.auth.mode == "stored"
        and not body.auth.secret
        and existing is not None
        and existing.kind == body.kind
        and existing.auth_mode == "stored"
        and bool(existing.ciphertext)
        and bool(body.auth.inject_as)
        and existing.inject_as == body.auth.inject_as
    )


# What a saved secret was entered for: where it is sent, and whose it is.
_SECRET_BELONGS_TO = {
    "iceberg": ("uri", "oauth2-server-uri", "auth", "aws"),
    "postgres": ("host", "port", "user"),
}


def _refuse_secret_elsewhere(existing, body) -> None:
    """400 when `body` would send the saved secret to another address, or as another account."""

    def _belongs_to(config):
        config = _normalized_config(body.kind, config)
        if body.kind == "postgres":
            config = {"port": 5432, **config}
        # A Firestore key is only ever sent to Google.
        return [config.get(key) for key in _SECRET_BELONGS_TO.get(body.kind, ())]

    if _belongs_to(existing.config) != _belongs_to(body.config):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enter the credential again: the saved one is only used with the address "
            "and account it was saved for.",
        )


def _saved_secret_for_test(body, identity: str) -> str:
    """The secret saved for the workspace being edited, to test its unsaved settings with.

    Owner-only, as saving them is.
    """
    ws = _get_workspace_or_404(_get_firestore_client(), body.workspace)
    _require_workspace_owner(ws, identity, body.workspace)
    existing = _binding_lib().read_catalog_binding(_catalogs_db(), body.workspace)
    if not _keeps_saved_secret(existing, body):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enter the credential: this workspace has none saved for these settings.",
        )

    _refuse_secret_elsewhere(existing, body)
    try:
        return _kms_lib().decrypt_secret(existing.ciphertext, existing.kms_key).decode("utf-8")
    except HTTPException:
        raise
    except Exception as exc:
        # decrypt_secret's own message is material-free; keep this one the same way.
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The saved credential could not be decrypted. Enter it again.",
        ) from exc


def _normalized_config(kind: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """`config` as the rest of the system expects it, whatever form it arrived in.

    Today that means one thing: a postgres `dsn` is expanded into the canonical
    host/port/dbname/user keys (see app/postgres_dsn.py). It runs at the three
    EDGES a customer-supplied config enters through - the two binding writers and
    the probe - so nothing downstream, here or in the worker, has to know that a
    connection string was ever an accepted way to say this.
    """
    if kind != "postgres":
        return config
    try:
        return expand_postgres_dsn(config)
    except InvalidDSN as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


def _metastore_for(binding, workspace: str):
    """A read-only handle on the workspace's external catalog.

    The name -> code step, kept local to this repo exactly as
    KNOWN_CATALOG_KINDS is; the worker holds its own copy for the query path.

    ONLY kinds with a metastore reach the construction below. Membership of
    KNOWN_CATALOG_KINDS is not sufficient and must never be treated as such:
    that tuple is derived from the UI descriptor, so every kind offered in the
    form is in it, and the last line here builds an ICEBERG metastore. A kind
    that is not Iceberg-shaped has to be refused above it, or it is handed
    another catalog's constructor and whatever its config happens to contain.
    """
    if binding.kind not in KNOWN_CATALOG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"this deployment cannot refresh the dataset list for a "
            f"{binding.kind!r} catalog",
        )
    if binding.kind == "postgres":
        # A PostgreSQL server is not a metastore: there is nothing to hand the
        # Iceberg constructor below. Its dataset list is projected by
        # `_postgres_projection`, which the sync route dispatches to by kind.
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="a PostgreSQL-backed workspace has no metastore handle; its dataset "
            "list is projected from the server's information_schema",
        )

    return _iceberg_metastore_class()(
        workspace=workspace,
        google_service_account=binding.google_service_account,
        **_binding_config(binding),
    )


def _binding_config(binding) -> dict:
    """The binding's config with its stored credential decrypted and injected.

    One copy of the material-free decrypt handling, shared by every path that
    opens the customer's catalog from a SAVED binding. The plaintext exists in
    the returned dict and nowhere else; nothing here logs or returns it.
    """
    # All the way down: a secret injected into a nested mapping must not reach the binding.
    config = copy.deepcopy(dict(binding.config))
    if binding.auth_mode == "stored":
        try:
            plaintext = _kms_lib().decrypt_secret(binding.ciphertext, binding.kms_key)
        except HTTPException:
            raise
        except Exception as exc:
            # decrypt_secret's own message is material-free; keep this one the
            # same way. Nothing here logs or returns any part of the secret.
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="the stored credential for this workspace could not be decrypted; "
                "the dataset list is unchanged",
            ) from exc
        _inject(config, binding.inject_as, plaintext.decode("utf-8"))
    return config


def _pg_connector_class():
    """opteryx-core's `PostgresConnector`, or a 501 saying which piece is missing.

    The projection binds each table through the SAME connector the engine
    queries with, so a column the engine would refuse at bind (an interval, an
    array, an undeclared numeric) is exactly the column the listing reports as
    unreadable - the stub never promises a table the query path cannot open.
    """
    try:
        from opteryx.connectors.postgres_connector import PostgresConnector
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing a PostgreSQL dataset list needs an opteryx-core release "
            "with the PostgreSQL connector installed here",
        ) from exc
    return PostgresConnector


# System schemas a listing never offers: they are the server's own, not the
# customer's data, and information_schema views carry types the engine refuses.
#
# `crdb_internal` and `pg_extension` are CockroachDB's equivalents. They are
# excluded here rather than left to the `pg_` name test below for a reason that
# is not cosmetic: `_postgres_row_counts` falls back to `count(*)` for every
# relation reporting a negative `reltuples`, CockroachDB reports NULL there for
# ALL of them, and crdb_internal exposes around ninety cluster-wide virtual
# tables - so leaving them in turned one refresh into ninety fan-out queries
# against the customer's cluster to count rows in tables that are never listed.
_POSTGRES_SYSTEM_SCHEMAS = (
    "pg_catalog",
    "information_schema",
    "crdb_internal",
    "pg_extension",
)

# A relation with no gathered statistics is counted exactly only below this many
# rows. Above it the count stays unknown: a catalog refresh must not turn into a
# full scan of a large table, and an estimate nobody asked for is worse than an
# honest absence.
_EXACT_COUNT_CAP = 100_000


def _firestore_projection(binding, stub_lib, workspace: str) -> tuple:
    """`(entries, notes)` for every Firestore collection the binding exposes.

    The workspace is the Firestore DATABASE and each top-level collection is an
    Opteryx collection holding one dataset, `documents` - so `/clients/*` lists
    as `clients.documents`, which is exactly how a query addresses it
    (`<workspace>.clients.documents`).

    The listing is one `listCollectionIds` walk (it names collections without
    reading them), filtered by the binding's `collections` allowlist inside the
    connector. Each collection then costs ONE billed document read: binding the
    relation through the engine's own connector proves it still holds a
    document, and the schema it returns is the fixed four columns every
    Firestore relation has. A collection id the catalog cannot spell (a dot, a
    leading `$`) is left out and counted in `notes["unlistable"]`.
    """
    try:
        from opteryx.connectors.firestore_connector import DOCUMENTS_DATASET
        from opteryx.connectors.firestore_connector import FirestoreConnector
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing a Firestore dataset list needs an opteryx-core release "
            "with the Firestore connector installed here",
        ) from exc

    gateway = FirestoreConnector(
        preserve_sql_case=binding.preserve_sql_case, prefix=workspace, **_binding_config(binding)
    )
    entries = []
    notes = {"listed": 0, "unreadable": 0, "unlistable": 0}
    for collection_id in gateway.list_collection_ids():
        if "." in collection_id or collection_id.startswith("$"):
            notes["unlistable"] += 1
            continue
        notes["listed"] += 1
        relation = f"{workspace}.{collection_id}.{DOCUMENTS_DATASET}"
        try:
            schema = gateway.table_engine(
                relation, telemetry=None, original_relation=relation
            ).get_dataset_schema()
        except Exception as exc:
            notes["unreadable"] += 1
            logger.info("catalog sync: firestore collection could not be read (%s)", type(exc).__name__)
            entries.append((collection_id, DOCUMENTS_DATASET, {stub_lib.RETAIN_DETAIL: True}))
            continue
        columns = [
            {
                "id": position,
                "name": column.name,
                "type": str(column.column_type),
                # The document id is always present; the rest is what Firestore sent.
                "nullable": column.name != "id",
            }
            for position, column in enumerate(schema.columns, start=1)
        ]
        entries.append((collection_id, DOCUMENTS_DATASET, {"schema": columns}))
    return entries, notes


def _postgres_projection(binding, stub_lib, workspace: str, analyze: bool = False) -> tuple:
    """`(entries, notes)` for every table and view the PostgreSQL server lists.

    The PostgreSQL counterpart of `_external_projection`. A schema is the
    collection and a table is the dataset, so `public.planets` on the server is
    dataset `planets` in collection `public` here - which is also exactly how
    a query addresses it (`<workspace>.public.planets`), so the listing and the
    query path agree by construction.

    Per table this costs one Parse/Describe round trip (the engine's own bind:
    exact OIDs and typmods, no data read) plus one `pg_class` row-count lookup;
    the listing itself is one `information_schema.tables` query. A table the
    engine cannot bind - a column type it refuses - is listed by name with
    `RETAIN_DETAIL`, the same degradation `_external_projection` applies to a
    table it can list but not open, and counted in `notes["unreadable"]`.

    `assert_safe_host` runs before any connection is opened, for the same
    reason `assert_safe_uri` gates an Iceberg refresh: the address came from a
    customer and this service is about to connect to it.
    """
    connector_class = _pg_connector_class()
    pg_query_text_rows = _pg_client()
    if pg_query_text_rows is None:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing a PostgreSQL dataset list needs an opteryx-core release "
            "with the PostgreSQL connector installed here",
        )

    config = _binding_config(binding)
    assert_safe_host(
        config.get("host"),
        "that address is not reachable from Opteryx - the server must be at a "
        "public address",
    )
    gateway = connector_class(preserve_sql_case=binding.preserve_sql_case, **config)

    # Asked once, here, because this is a moment we are already connected. It
    # does not change what this function collects today - see the note on
    # `notes["server_flavour"]` below - it records what answered, so the
    # workspace can be marked without opening another connection.
    identity = read_server_identity(pg_query_text_rows, gateway.connection_config)

    placeholders = ", ".join(f"${index}" for index in range(1, len(_POSTGRES_SYSTEM_SCHEMAS) + 1))
    system_schemas = list(_POSTGRES_SYSTEM_SCHEMAS)
    rows = pg_query_text_rows(
        gateway.connection_config,
        # `table_type` travels because one consumer needs it: CockroachDB
        # publishes statistics for TABLES only, and asking a view for them
        # answers `"x" is not a table` - one wasted round trip and one log
        # line per view, every refresh.
        "SELECT table_schema, table_name, table_type FROM information_schema.tables "
        f"WHERE table_schema NOT IN ({placeholders}) "
        "AND table_type IN ('BASE TABLE', 'VIEW', 'FOREIGN') "
        "ORDER BY table_schema, table_name",
        system_schemas,
    )

    # `information_schema.columns` is SQL standard and every one of these
    # engines answers it, so nullability is asked the same way whatever is at
    # the other end. It is a fact the wire protocol cannot carry: a
    # `RowDescription` has a name, an OID and a typmod and nothing else.
    nullability = _degrade(
        "nullability",
        lambda: _postgres_nullability(
            pg_query_text_rows, gateway, placeholders, system_schemas
        ),
        {},
    )

    # Keys are LAW where every other thing this refresh collects is an estimate,
    # and they are collected the standard way because every engine bound through
    # this connector answers it - see `_relation_keys`. Degraded all the same: a
    # server that will not answer costs the listing its key metadata, not its
    # listing.
    keys = _degrade(
        "keys",
        lambda: _relation_keys(pg_query_text_rows, gateway, placeholders, system_schemas),
        {},
    )

    listed_tables = [
        (schema_name, table_name)
        for schema_name, table_name, _ in rows
        if not schema_name.startswith("pg_")
    ]
    # Statistics exist for stored relations. A view has none of its own on any
    # of these engines - PostgreSQL just returns no `pg_stats` rows, which costs
    # nothing, but Cockroach answers with an error, and that is a query worth
    # not issuing.
    stats_tables = [
        (schema_name, table_name)
        for schema_name, table_name, table_type in rows
        if not schema_name.startswith("pg_") and table_type != "VIEW"
    ]
    # Before reading statistics, not after: ANALYZE is what MAKES them, so a
    # refresh that ran it and then read the old numbers would report the state
    # it just replaced. Cockroach accepts ANALYZE as well, for the same effect.
    analyzed = _run_source_analyze(pg_query_text_rows, gateway, listed_tables) if analyze else 0

    # Statistics reach the planner as a HINT manifest - never authoritative,
    # since the server moves under them - which is what lets a relation here be
    # costed for selectivity, join ordering and distinct counts through the
    # estimator's existing surface. WHERE they come from depends on what
    # answered:
    #
    #   PostgreSQL and its close forks keep them in `pg_stats`, `reltuples` and
    #   `relpages`, which are ANALYZE's own output.
    #
    #   CockroachDB speaks the same wire protocol and keeps none of those. It
    #   publishes the same facts through `SHOW STATISTICS`, so that is what it
    #   is asked. The alternative is not a loud failure: on a live v26.2.6
    #   cluster `pg_stats` has zero rows and `pg_class.reltuples` is NULL for
    #   every relation - both perfectly well-formed answers meaning nothing.
    #
    # Every other engine is read the PostgreSQL way, because that is what the
    # connector already assumed and what an unrecognised server is reported as.
    # The guard below is what keeps that assumption cheap to be wrong about.
    if identity.flavour == COCKROACHDB:
        column_stats, row_counts = _degrade(
            "cockroach statistics",
            lambda: _cockroach_statistics(pg_query_text_rows, gateway, stats_tables),
            ({}, {}),
        )
        # Cockroach's storage is ranges, not heap files, and it does not
        # implement `pg_total_relation_size` at all - it answers `unknown
        # function` (42883). A byte size is simply not a fact this engine
        # offers here, and absent beats invented.
        sizes = {}
        # Cockroach clusters by the primary index, so the ORDER is already known
        # from `keys` and only the per-column direction is missing. Nothing here
        # asks about `CLUSTER` or declarative partitioning: it has neither.
        key_directions = _degrade(
            "key directions",
            lambda: _cockroach_key_directions(
                pg_query_text_rows, gateway, placeholders, system_schemas
            ),
            {},
        )
        clustered = {}
        partition_columns = {}
    else:
        column_stats = _degrade(
            "column statistics",
            lambda: _postgres_column_stats(
                pg_query_text_rows, gateway, placeholders, system_schemas
            ),
            {},
        )
        row_counts = _degrade(
            "row counts",
            lambda: _postgres_row_counts(
                pg_query_text_rows, gateway, placeholders, system_schemas
            ),
            {},
        )
        sizes = _degrade(
            "table sizes", lambda: _postgres_table_sizes(pg_query_text_rows, gateway), {}
        )
        clustered = _degrade(
            "clustering",
            lambda: _postgres_clustered_columns(
                pg_query_text_rows, gateway, placeholders, system_schemas
            ),
            {},
        )
        partition_columns = _degrade(
            "partitioning",
            lambda: _postgres_partition_columns(
                pg_query_text_rows, gateway, placeholders, system_schemas
            ),
            {},
        )
        key_directions = {}

    store = _workspace_metadata_store(workspace)

    entries = []
    # `unanalyzed` is what the caller needs to be TOLD: a table with no
    # per-column statistics plans on its row count alone, and one ANALYZE on the
    # source is the whole fix. Silence about that is how a workspace sits with
    # no statistics indefinitely while every refresh reports success.
    notes = {
        "listed": 0,
        "unreadable": 0,
        "unanalyzed": 0,
        "analyzed": analyzed,
        # What answered, for the caller to record - and what chose the
        # statistics path above: PostgreSQL's planner catalogs, or Cockroach's
        # own `SHOW STATISTICS`.
        "server_flavour": identity.flavour,
        "server_version": identity.version,
    }
    for schema_name, table_name, _table_type in rows:
        if schema_name.startswith("pg_"):
            continue  # pg_toast and friends: server internals, never data
        notes["listed"] += 1
        try:
            table = gateway.table_engine(f"{schema_name}.{table_name}", telemetry=None)
            relation = table.get_dataset_schema()
        except Exception as exc:
            # The engine would refuse this table at bind for the same reason,
            # so the listing must not promise it in full. Name only.
            notes["unreadable"] += 1
            logger.info(
                "catalog sync: postgres table could not be bound (%s)", type(exc).__name__
            )
            entries.append((schema_name, table_name, {stub_lib.RETAIN_DETAIL: True}))
            continue

        table_keys = keys.get((schema_name, table_name))
        detail: dict = {
            "schema": _postgres_columns(
                relation,
                nullability.get((schema_name, table_name), {}),
                table_keys,
                table,
            )
        }
        table_stats = column_stats.get((schema_name, table_name), {})
        if not table_stats:
            notes["unanalyzed"] += 1

        # Structure, not statistics: what the server GUARANTEES about where the
        # rows are, which is why it is projected onto the dataset document
        # rather than into the hint manifest. `sort-orders` and
        # `partition-columns` are the fields odata and the engine's own
        # `information_schema.tables` already read - see `_sort_order_entry`.
        sort_order = _postgres_sort_order(
            relation,
            identity.flavour,
            table_keys,
            clustered.get((schema_name, table_name), []),
            key_directions.get((schema_name, table_name), {}),
            table_stats,
        )
        if sort_order:
            detail["sort_orders"] = sort_order
        partitions = partition_columns.get((schema_name, table_name))
        if partitions:
            detail["partition_columns"] = partitions
        # The count this refresh established, which knows more than the
        # connector's own bind-time estimate: that reads `reltuples` only, and
        # `reltuples` is -1 for a relation nobody has ANALYZEd or VACUUMed.
        row_count = row_counts.get((schema_name, table_name))
        if row_count is None:
            row_count = relation.row_count_estimate
        statistics = {}
        if row_count is not None:
            statistics["row-count"] = int(row_count)
        size = sizes.get((schema_name, table_name))
        if size:
            statistics["total-file-size-bytes"] = size
        if statistics:
            detail["statistics"] = statistics

        manifest_path = _write_postgres_stats_manifest(
            store,
            workspace,
            schema_name,
            table_name,
            relation,
            row_count,
            size,
            table_stats,
        )
        if manifest_path:
            detail["manifest_list"] = manifest_path
        entries.append((schema_name, table_name, detail))

    return entries, notes


class _ColumnStats(NamedTuple):
    """Everything `pg_stats` knows about one column.

    `low`/`high` are the first and last HISTOGRAM BOUNDARY as text - which is
    the smallest and largest value ANALYZE saw in its sample, so a range hint
    and not a proven bound. That is exactly what a hint manifest is for; the
    five consumers that would treat a bound as law are gated off it.
    """

    null_frac: float
    n_distinct: float
    avg_width: int
    low: Optional[str]
    high: Optional[str]
    # PostgreSQL's own clustering measure: -1..1, how well the column's value
    # order matches the physical row order in the heap. Not a per-column hint
    # like the rest of this tuple - it is read by `_postgres_sort_order`, which
    # will not claim a table is ordered on a column the server says is
    # scattered. None where ANALYZE could not compute one (an unordered type).
    correlation: Optional[float] = None


def _postgres_column_stats(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): {column: _ColumnStats}}` from `pg_stats`.

    One query for the whole database. PostgreSQL computed all of it during
    ANALYZE, so it costs nothing to read - unlike the Iceberg path's per-column
    statistics, which need a manifest read per table.

    The histogram boundaries are extracted SERVER-SIDE rather than by parsing
    `{a,b,c}` text here: `histogram_bounds` is an anyarray whose text form
    quotes and escapes per element, so splitting it client-side is wrong for
    any value containing a comma or a quote.

    A table nobody has ANALYZEd is simply absent, and so is a column: `pg_stats`
    has a row only where statistics exist. Absence means "not known", never zero.
    """
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT schemaname, tablename, attname, null_frac::text, n_distinct::text, "
        "avg_width::text, "
        "(histogram_bounds::text::text[])[1], "
        "(histogram_bounds::text::text[])[array_length(histogram_bounds::text::text[], 1)], "
        "correlation::text "
        "FROM pg_catalog.pg_stats "
        f"WHERE schemaname NOT IN ({placeholders})",
        system_schemas,
    )
    stats: dict = {}
    for (
        schema_name,
        table_name,
        column_name,
        null_frac,
        n_distinct,
        avg_width,
        low,
        high,
        correlation,
    ) in rows:
        if null_frac is None or n_distinct is None:
            continue
        stats.setdefault((schema_name, table_name), {})[column_name] = _ColumnStats(
            null_frac=float(null_frac),
            n_distinct=float(n_distinct),
            avg_width=int(avg_width) if avg_width is not None else 0,
            low=low,
            high=high,
            correlation=_as_float(correlation),
        )
    return stats


def _as_float(value):
    """One numeric text column from a catalog query, or None."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _degrade(what: str, collect, fallback):
    """Run a statistics collector, or give up on it without giving up the run.

    These are HINTS. A listing is worth writing without them, and an engine
    that speaks the PostgreSQL wire protocol without keeping PostgreSQL's
    planner catalogs should cost the customer a less-well-costed query, not a
    dataset list that will not refresh. The collectors that read the customer's
    catalogs are wrapped; the listing itself is not, because a refresh that
    cannot list has genuinely learned nothing.
    """
    try:
        return collect()
    except Exception as exc:  # noqa: BLE001 - a hint is never worth the run
        logger.info("catalog sync: %s unavailable (%s)", what, type(exc).__name__)
        return fallback


def _unquote_crdb_literal(text: Optional[str]) -> Optional[str]:
    """One `SHOW HISTOGRAM` upper_bound as a plain value string.

    Cockroach renders a bucket bound as a SQL LITERAL, not as a bare value:
    text, dates and timestamps come back single-quoted (`'A'`,
    `'1992-01-04'`) while numerics do not (`914.00`). Handing the quoted form
    to `_ordinal_bounds` would ordinalize the QUOTE character and produce a
    bound that is wrong rather than absent - so the quotes come off here, once,
    for every type.
    """
    if text is None:
        return None
    value = text.strip()
    if len(value) >= 2 and value.startswith("'") and value.endswith("'"):
        # Doubled quotes are how a literal escapes one; undo that too.
        return value[1:-1].replace("''", "'")
    return value


def _cockroach_histogram_bounds(pg_query_text_rows, gateway, histogram_id):
    """`(low, high)` for one column, from `SHOW HISTOGRAM <id>`, or `(None, None)`.

    Costs ONE query per column: each statistic's buckets sit behind their own
    `histogram_id` and there is no way to ask for several at once. Only the
    newest generation's histograms are fetched (see the caller), so the price
    is one query per column per refresh, not per generation.

    The buckets arrive in ASCENDING VALUE order, and that order is the only
    thing that can be relied on: `upper_bound` is a STRING column whatever the
    column's real type, so `ORDER BY upper_bound` sorts 998272 BELOW 99938 and
    `min()`/`max()` over it are lexicographic. The ends are therefore taken
    POSITIONALLY.

    ⛔ The outermost bucket is often a WALL rather than a value. Cockroach pads
    a histogram over an ordered domain with an open-ended bucket at each end,
    and it spells that padding differently per type - `-infinity`/`infinity` on
    every DATE column here, but the INT32 domain extremes on `l_partkey`, whose
    real range is 1..50000. Reading a wall as a bound overstated that column's
    range by ~85,000x, which is a hint bad enough to be worth nothing.

    `equal_rows` is what tells them apart, and it does so without knowing the
    type: it counts the rows EQUAL TO this bucket's upper bound, so a wall
    reports zero and a bound the data actually contains does not. Verified
    across all four shapes on this cluster - the `-infinity` and INT32 walls
    report 0, while `l_orderkey`'s real 4/1499938 and `l_returnflag`'s 'A'/'R'
    report 40, 40 and 362755, 369043.

    Trimmed from the ENDS INWARD, not filtered globally: an interior bucket may
    legitimately hold no rows at its own upper bound, and we are only ever
    looking for the outermost bound that IS a value.

    A range hint, never a proven bound: ANALYZE sampled it, so the true
    extremes may sit outside, and trimming a wall moves the hint inward again.
    Both file-pruning consumers are gated on `Manifest.stats_are_authoritative`,
    which this manifest never sets, so these can only ever shape a cost estimate.

    One column's failure is not the table's - the caller keeps whatever else it
    read.
    """
    if not str(histogram_id).strip().isdigit():
        # Interpolated, not bound: SHOW HISTOGRAM takes no parameters. The id
        # comes off the wire, so it is checked rather than trusted.
        return None, None
    try:
        rows = pg_query_text_rows(
            gateway.connection_config,
            "SELECT upper_bound::text, equal_rows::text "
            f"FROM [SHOW HISTOGRAM {histogram_id}]",
            [],
        )
    except Exception as exc:
        logger.info(
            "catalog sync: cockroach histogram %s unreadable (%s)",
            histogram_id,
            type(exc).__name__,
        )
        return None, None

    buckets = [
        (_unquote_crdb_literal(upper_bound), _as_int(equal_rows) or 0)
        for upper_bound, equal_rows in (rows or ())
    ]
    low_index = 0
    high_index = len(buckets) - 1
    while low_index <= high_index and not buckets[low_index][1]:
        low_index += 1
    while high_index >= low_index and not buckets[high_index][1]:
        high_index -= 1
    if low_index > high_index:
        return None, None
    low, high = buckets[low_index][0], buckets[high_index][0]
    if low is None or high is None:
        return None, None
    return low, high


def _cockroach_statistics(pg_query_text_rows, gateway, relations) -> tuple:
    """`(column_stats, row_counts)` from CockroachDB's own `SHOW STATISTICS`.

    Cockroach speaks the PostgreSQL wire protocol but does not keep
    PostgreSQL's planner catalogs: `pg_stats` is not its statistics store and
    `pg_class.reltuples` is not its row count. Reading those would not fail
    loudly - it would return something shaped right and meaning nothing, which
    a hint manifest would then carry into the planner. So the same numbers are
    asked for the way Cockroach actually publishes them.

    `SHOW STATISTICS FOR TABLE x` returns one row per statistic, most usefully
    `column_names, row_count, distinct_count, null_count, avg_size`. That is
    per table rather than one query for the database - the cost this path pays
    for being right.

    Every value arrives as TEXT and `column_names` as an array's text form
    (`{c_custkey}`, or `{l_orderkey,l_linenumber}` for a multi-column
    statistic, which describes a combination and is skipped).

    The ordering matters more than it looks. Cockroach's automatic statistics
    accumulate: a table carries every generation it has ever had, so a relation
    loaded in stages shows the same column three times with three different
    row counts. `ORDER BY created` with later rows overwriting is what makes
    the NEWEST generation win - verified against a `lineitem` holding three
    (105k, 705k, 1.3M rows) whose true count is 1,499,579.

    Histogram bounds sit behind a `histogram_id` and cost one `SHOW HISTOGRAM`
    per column - see `_cockroach_histogram_bounds`, and the second pass below
    that pays that price only for the generation that won.

    One table's failure is not the run's: a relation whose statistics cannot be
    read is left unknown, exactly as an un-ANALYZEd PostgreSQL table is.

    Verified against CockroachDB Cloud v26.2.6.
    """
    column_stats: dict = {}
    row_counts: dict = {}

    for schema_name, table_name in relations:
        quoted = f"{_quote_pg_identifier(schema_name)}.{_quote_pg_identifier(table_name)}"
        try:
            rows = pg_query_text_rows(
                gateway.connection_config,
                "SELECT column_names, row_count, distinct_count, null_count, avg_size, "
                f"histogram_id FROM [SHOW STATISTICS FOR TABLE {quoted}] ORDER BY created",
                [],
            )
        except Exception as exc:
            logger.info(
                "catalog sync: cockroach statistics unavailable for %s (%s)",
                table_name,
                type(exc).__name__,
            )
            continue

        # The histogram behind the WINNING generation of each column, resolved
        # after the loop. Fetching inside it would pay a query per column per
        # generation for bounds that the next generation overwrites anyway.
        histogram_ids: dict = {}
        for column_names, row_count, distinct_count, null_count, avg_size, histogram_id in rows:
            names = _cockroach_column_names(column_names)
            # Multi-column statistics describe a combination, not a column, and
            # every consumer of this manifest asks about one column at a time.
            if len(names) != 1:
                continue
            total = _as_int(row_count)
            if total is None:
                continue
            row_counts[(schema_name, table_name)] = total
            nulls = _as_int(null_count) or 0
            distinct = _as_int(distinct_count)
            if distinct is None:
                continue
            # Later rows win: `created` ordered them, so the newest statistic
            # for a column overwrites the older one.
            column_stats.setdefault((schema_name, table_name), {})[names[0]] = _ColumnStats(
                # pg_stats reports a FRACTION; Cockroach reports a count. The
                # manifest speaks the pg_stats dialect, so convert here rather
                # than teaching every reader both.
                null_frac=(nulls / total) if total else 0.0,
                # Positive means an absolute count in pg_stats too, which is
                # what Cockroach's distinct_count already is.
                n_distinct=float(distinct),
                avg_width=_as_int(avg_size) or 0,
                # Filled in below, from this column's own histogram.
                low=None,
                high=None,
            )
            histogram_ids[names[0]] = histogram_id

        # Second pass: one SHOW HISTOGRAM per column that has one, for the
        # newest generation only. A column with no histogram (a multi-column
        # statistic, or a type Cockroach does not histogram) keeps low/high
        # None, which the manifest already treats as "no bounds".
        table_stats = column_stats.get((schema_name, table_name))
        for column_name, histogram_id in histogram_ids.items():
            if histogram_id is None or column_name not in (table_stats or {}):
                continue
            low, high = _cockroach_histogram_bounds(
                pg_query_text_rows, gateway, histogram_id
            )
            if low is None or high is None:
                continue
            table_stats[column_name] = table_stats[column_name]._replace(low=low, high=high)

    return column_stats, row_counts


def _cockroach_column_names(value) -> list:
    """The `column_names` cell as a list of names.

    It is a string array, and the text form is `{id}` or `{a,b}`. Split only
    what the braces enclose; a name containing a comma would be quoted, and
    this deliberately takes the simple reading and lets a multi-column
    statistic - where that could bite - be skipped by the caller anyway.
    """
    if isinstance(value, (list, tuple)):
        return [str(name) for name in value]
    text = str(value or "").strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    return [name.strip().strip('"') for name in text.split(",") if name.strip()]


def _as_int(value):
    """`int` or None. These arrive as text over the wire and a server is free
    to answer something unparseable; a statistic that will not parse is a
    statistic we do not have."""
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _postgres_row_counts(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): rows}` - the count, not merely the planner's estimate.

    `pg_class.reltuples` is the cheap answer but it is -1 for a relation that has
    never been ANALYZEd or VACUUMed, which is NOT the same as empty: this
    workspace had two tables holding rows reporting -1, and reading that as
    "nothing known" left them with no manifest at all.

    So a negative `reltuples` falls back to `count(*)`, guarded by a cheap probe
    rather than by `relpages` - an unvacuumed relation reports zero pages while
    holding rows, so a page test would wave through exactly the tables the
    fallback exists for. The probe reads one row beyond the cap and counts only
    when the relation is under it; anything larger keeps the unknown, because a
    full scan of a large table is not a price a catalog refresh may pay.
    """
    counts: dict = {}
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT n.nspname, c.relname, c.reltuples::bigint::text "
        "FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        f"WHERE n.nspname NOT IN ({placeholders}) AND c.relkind IN ('r', 'p', 'm', 'f')",
        system_schemas,
    )
    for schema_name, table_name, reltuples in rows:
        estimate = int(reltuples) if reltuples is not None else -1
        if estimate >= 0:
            counts[(schema_name, table_name)] = estimate
            continue
        quoted = f'{_quote_pg_identifier(schema_name)}.{_quote_pg_identifier(table_name)}'
        try:
            probe = pg_query_text_rows(
                gateway.connection_config,
                f"SELECT count(*)::text FROM (SELECT 1 FROM {quoted} LIMIT {_EXACT_COUNT_CAP + 1}) s",
                [],
            )
            probed = int(probe[0][0])
            if probed <= _EXACT_COUNT_CAP:
                counts[(schema_name, table_name)] = probed
        except Exception as exc:
            logger.info(
                "catalog sync: could not count %s (%s)", table_name, type(exc).__name__
            )
    return counts


def _quote_pg_identifier(name: str) -> str:
    """Double-quote a PostgreSQL identifier, escaping embedded quotes."""
    return '"' + name.replace('"', '""') + '"'


def _run_source_analyze(pg_query_text_rows, gateway, tables) -> int:
    """`ANALYZE` each relation on the customer's server. Returns how many ran.

    The ONLY statement this service issues against a customer's database that is
    not a read. ANALYZE writes no data - it samples and updates the planner's own
    statistics - but it does take a lock and cost IO there, so it is never
    implicit: the caller asks for it, and a refresh that did not ask is
    read-only exactly as before.

    One failure does not stop the rest. A relation the credential may not analyze
    is skipped and counted out, because the listing and whatever statistics DO
    exist are still worth writing.
    """
    analyzed = 0
    for schema_name, table_name in tables:
        quoted = f'{_quote_pg_identifier(schema_name)}.{_quote_pg_identifier(table_name)}'
        try:
            pg_query_text_rows(gateway.connection_config, f"ANALYZE {quoted}", [])
            analyzed += 1
        except Exception as exc:
            logger.info(
                "catalog sync: ANALYZE skipped for %s (%s)", table_name, type(exc).__name__
            )
    return analyzed


def _postgres_nullability(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): {column: nullable}}` for the whole database.

    The engine's own schema cannot answer this. A binding describes a statement
    over the wire, and PostgreSQL's `RowDescription` carries no nullability, so
    the connector leaves every column nullable - the permissive direction, where
    the cost is a lost optimisation rather than a wrong answer. Asking per bind
    would put a round trip on every query; asking once per refresh puts it
    nowhere near the hot path, which is why this lives here and not in the
    connector.
    """
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT table_schema, table_name, column_name, is_nullable "
        "FROM information_schema.columns "
        f"WHERE table_schema NOT IN ({placeholders})",
        system_schemas,
    )
    nullability: dict = {}
    for schema_name, table_name, column_name, is_nullable in rows:
        nullability.setdefault((schema_name, table_name), {})[column_name] = is_nullable == "YES"
    return nullability


class _RelationKeys(NamedTuple):
    """Which of a relation's columns the SERVER guarantees are keys.

    `primary_key` is the primary key's columns IN KEY ORDER - order is the whole
    point on an engine that clusters by it, so a set would lose the fact worth
    collecting.

    `unique_columns` holds only columns that are unique ON THEIR OWN: a
    single-column PRIMARY KEY or UNIQUE constraint. A column that is merely part
    of a composite key is NOT unique and must not be listed - the one consumer
    for this is "distinct in every row", and claiming it for `(order_id, line_no)`'s
    `order_id` is a wrong answer rather than a weak hint.
    """

    primary_key: tuple
    unique_columns: frozenset


def _relation_keys(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): _RelationKeys}` for the whole database.

    `information_schema` rather than `pg_catalog`, deliberately, and it is the
    only collector here that needs no flavour guard: PRIMARY KEY and UNIQUE are
    SQL-standard and every engine bound through this connector - PostgreSQL,
    CockroachDB, Yugabyte, the managed forks - answers these two views the same
    way. The flavour-specific collectors below ENRICH this; none of them replace
    it, so a server we have never seen still contributes its keys.

    Constraints are law, unlike everything else this refresh collects. A key is
    not an ANALYZE estimate that drifts with the data - it is enforced on every
    write, so a column the server calls unique IS distinct in every row until
    somebody runs DDL. That is why it is worth one more query on a path that is
    otherwise careful about them.

    The privilege story is the other reason. `pg_stats` is filtered by COLUMN
    privilege and silently returns nothing to a user who cannot read the table,
    which is the common shape of a locked-down reporting account; these views
    are filtered by whether the user can see the TABLE, which - given the
    listing already found it - it can. On such a server keys may be the only
    metadata this refresh manages to collect at all.
    """
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT tc.table_schema, tc.table_name, tc.constraint_name, tc.constraint_type, "
        "kcu.column_name, kcu.ordinal_position::text "
        "FROM information_schema.table_constraints tc "
        "JOIN information_schema.key_column_usage kcu "
        "ON kcu.constraint_schema = tc.constraint_schema "
        "AND kcu.constraint_name = tc.constraint_name "
        "AND kcu.table_schema = tc.table_schema "
        "AND kcu.table_name = tc.table_name "
        "WHERE tc.constraint_type IN ('PRIMARY KEY', 'UNIQUE') "
        f"AND tc.table_schema NOT IN ({placeholders}) "
        "ORDER BY tc.table_schema, tc.table_name, tc.constraint_name, kcu.ordinal_position",
        system_schemas,
    )

    # Grouped by CONSTRAINT first, because "is this column unique on its own"
    # cannot be answered one row at a time - it depends on how many columns the
    # constraint the row belongs to turned out to have.
    constraints: dict = {}
    for schema_name, table_name, constraint_name, constraint_type, column_name, position in rows:
        if column_name is None:
            continue
        constraints.setdefault((schema_name, table_name), {}).setdefault(
            (constraint_name, constraint_type), []
        ).append((_as_int(position) or 0, column_name))

    keys: dict = {}
    for relation, by_constraint in constraints.items():
        primary_key: tuple = ()
        unique_columns: set = set()
        for (_, constraint_type), members in by_constraint.items():
            columns = [column for _, column in sorted(members)]
            if constraint_type == "PRIMARY KEY":
                primary_key = tuple(columns)
            if len(columns) == 1:
                unique_columns.add(columns[0])
        keys[relation] = _RelationKeys(primary_key, frozenset(unique_columns))
    return keys


# How closely a PostgreSQL table's physical row order must match a column's
# value order before the projection will call the table SORTED on it.
#
# `CLUSTER` is a ONE-TIME rewrite, not a maintained property: the moment rows
# are inserted the order decays, and `pg_index.indisclustered` keeps saying yes
# forever. So the declaration alone is not enough to project - `pg_stats.
# correlation` is what says whether it is still TRUE, and the floor is set just
# below the 1.0 a fresh CLUSTER produces because the field this feeds reads as a
# statement that the table IS ordered, not that it once was.
_CLUSTERED_CORRELATION_FLOOR = 0.99


def _postgres_clustered_columns(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): [(column, descending), ...]}` for CLUSTERed tables.

    PostgreSQL stores rows in a heap and no index order is maintained by it, so
    the only declaration of physical order a table can carry is the index it was
    last `CLUSTER`ed on. That is what `indisclustered` marks, and this reads it
    with the index's own column order and per-column DESC flag - `indoption`'s
    low bit, indexed from zero against the one-based ordinality, which is why
    the subscript is `ord - 1`.

    Two exclusions worth naming. `indisvalid` keeps out an index left behind by
    a failed `CREATE INDEX CONCURRENTLY`: it exists, it is marked clustered, and
    it indexes an incomplete set of rows. `attnum > 0` keeps out expression
    index entries, which `indkey` records as 0 and which name no column this
    projection could resolve.

    Whether the order has SURVIVED is not decided here - see
    `_postgres_sort_order`, which checks it against the correlation ANALYZE
    measured.
    """
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT n.nspname, c.relname, a.attname, (i.indoption[k.ord - 1] & 1)::text "
        "FROM pg_catalog.pg_index i "
        "JOIN pg_catalog.pg_class c ON c.oid = i.indrelid "
        "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true "
        "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum "
        "WHERE i.indisclustered AND i.indisvalid AND k.attnum > 0 "
        f"AND n.nspname NOT IN ({placeholders}) "
        "ORDER BY n.nspname, c.relname, k.ord",
        system_schemas,
    )
    clustered: dict = {}
    for schema_name, table_name, column_name, descending in rows:
        clustered.setdefault((schema_name, table_name), []).append((column_name, descending == "1"))
    return clustered


def _postgres_partition_columns(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): [column, ...]}` for declaratively partitioned tables.

    `PARTITION BY RANGE/LIST/HASH` is the one piece of structure a PostgreSQL
    server holds that means what a partition spec means here: the rows really
    are separated by these columns' values, and the server enforces it. Which is
    why it is projected as `partition_columns` rather than as another hint.

    Expression partitioning (`PARTITION BY RANGE ((a + b))`) records 0 in
    `partattrs` and names no column, so it is filtered out for the same reason
    an expression index is above: there is no column to report.

    `pg_partitioned_table` is PostgreSQL 10 and later, and a fork need not have
    it at all. The caller degrades this collector, so a server without it
    reports no partitioning instead of failing the refresh.
    """
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT n.nspname, c.relname, a.attname "
        "FROM pg_catalog.pg_partitioned_table p "
        "JOIN pg_catalog.pg_class c ON c.oid = p.partrelid "
        "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "JOIN LATERAL unnest(p.partattrs) WITH ORDINALITY AS k(attnum, ord) ON true "
        "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum "
        f"WHERE k.attnum > 0 AND n.nspname NOT IN ({placeholders}) "
        "ORDER BY n.nspname, c.relname, k.ord",
        system_schemas,
    )
    partitions: dict = {}
    for schema_name, table_name, column_name in rows:
        partitions.setdefault((schema_name, table_name), []).append(column_name)
    return partitions


def _cockroach_key_directions(pg_query_text_rows, gateway, placeholders, system_schemas) -> dict:
    """`{(schema, table): {column: descending}}` from CockroachDB's index list.

    Only the DIRECTION. Which columns form the primary key is already known from
    `_relation_keys`, and asking twice would be two answers that can disagree;
    what that portable query cannot carry is that CockroachDB lets a primary key
    column be DESC, and a sort order claiming ascending for one is wrong rather
    than vague.

    `information_schema.statistics` is CockroachDB's own spelling of the index
    list and is not PostgreSQL's - PostgreSQL has no such view, which is why
    this is reached only on the Cockroach branch. A server that answers it
    differently costs the DIRECTION and nothing else: the caller degrades to
    `{}` and every column is then read as ascending, which is what a primary key
    is unless someone said otherwise.
    """
    rows = pg_query_text_rows(
        gateway.connection_config,
        "SELECT table_schema, table_name, column_name, direction "
        "FROM information_schema.statistics "
        f"WHERE table_schema NOT IN ({placeholders})",
        system_schemas,
    )
    directions: dict = {}
    for schema_name, table_name, column_name, direction in rows:
        if column_name is None or direction is None:
            continue
        directions.setdefault((schema_name, table_name), {}).setdefault(
            column_name, str(direction).upper() == "DESC"
        )
    return directions


def _postgres_table_sizes(pg_query_text_rows, gateway) -> dict:
    """`{(schema, table): bytes}` - the table plus its indexes and TOAST.

    Keyed off `pg_class.oid` rather than a name built into `pg_total_relation_size`,
    so a schema or table whose name needs quoting cannot change what is measured.
    Views are absent by relkind: they have no storage of their own, and reporting
    zero for one would read as an empty table rather than as "not applicable".

    Returns `{}` if the server cannot answer at all. `pg_total_relation_size` is
    a PostgreSQL built-in, not part of the wire protocol, and a PostgreSQL-
    COMPATIBLE server need not have it - CockroachDB does not, because it stores
    ranges rather than the heap-and-TOAST layout the number describes. That is a
    missing FACT about an optional field, and every consumer of it is already
    written for absence (`if size:`), so it degrades here rather than ending the
    refresh: a server that cannot be asked for sizes can still be catalogued,
    which is the part the customer is actually asking for.
    """
    try:
        rows = pg_query_text_rows(
            gateway.connection_config,
            "SELECT n.nspname, c.relname, pg_total_relation_size(c.oid)::text "
            "FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind IN ('r', 'p', 'm', 'f')",
            [],
        )
    except Exception as exc:
        # The listing query already succeeded on this connection, so this is
        # about the STATEMENT, not about reaching the server.
        logger.info(
            "catalog sync: postgres server reports no table sizes (%s)", type(exc).__name__
        )
        return {}
    sizes: dict = {}
    for schema_name, table_name, size in rows:
        if size is None:
            continue
        sizes[(schema_name, table_name)] = int(size)
    return sizes


class InvalidBucketError(RuntimeError):
    """A metadata store reached the writer with no bucket - a broken invariant,
    never a configuration state. `_workspace_metadata_store` raises a 501 for
    the configuration case before a store is ever built."""


def _workspace_metadata_store(workspace: str):
    """`(file_io, gcs_bucket)` for this workspace's own metadata storage.

    Nearly the handle `provision_catalog_namespace` builds, with one addition
    that is the whole point: `gcs_bucket`. `OpteryxCatalog.__init__` defaults it
    to None and stores it verbatim, and provisioning never needed it because it
    only touches Firestore - so a handle built that way reports NO BUCKET, and
    anything reading `catalog.gcs_bucket` gets None rather than the deployment's
    storage.

    Raises if the deployment has no bucket configured. That is not "no
    statistics to store" - it is a deployment that cannot store a native
    workspace's data either, and reporting it as a quiet no-op is precisely what
    made an entire refresh look successful while writing nothing at all.
    """
    from opteryx_catalog import OpteryxCatalog

    from app.workspaces import _catalog_database
    from app.workspaces import _catalog_project

    bucket = get_config("GCS_BUCKET")
    if not bucket:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="this deployment has no GCS_BUCKET configured, so workspace metadata "
            "cannot be stored",
        )
    catalog = OpteryxCatalog(
        workspace,
        firestore_project=_catalog_project(),
        firestore_database=_catalog_database(),
        gcs_bucket=bucket,
    )
    return catalog.io, catalog.gcs_bucket


def _stats_manifest_path(bucket: str, workspace: str, schema_name: str, table_name: str) -> str:
    """Where a relation's statistics manifest lives.

    MUST match `PostgresConnector.stats_manifest_path` in opteryx-core, which is
    the READER. The two cannot share code - the engine does not import the
    control plane - so they share this comment instead: the layout is the one
    `OpteryxConnector._dataset_location` produces plus `metadata/`, and the file
    is named for the dataset because there is no snapshot id to name it after.
    """
    return (
        f"gs://{bucket}/{workspace}/{schema_name}/{table_name}"
        f"/metadata/manifest-{table_name}.parquet"
    )


def _write_postgres_stats_manifest(
    store, workspace, schema_name, table_name, relation, row_count, size, column_stats
):
    """Write one relation's statistics manifest where the engine looks for it.

    Each refresh REWRITES the one file rather than adding a snapshot's worth, so
    a workspace's metadata does not grow with how often anyone presses refresh.

    Returns the PATH on success so the caller can record it on the dataset
    document; None when there was nothing to write or the write failed.

    Never fails the refresh. The dataset listing is what the caller asked for and
    it is already correct by this point; statistics are an optimisation on top,
    and a storage failure must not cost the listing.
    """
    file_io, bucket = store
    if not bucket:  # pragma: no cover - see _workspace_metadata_store
        raise InvalidBucketError("a metadata store was built with no bucket")
    try:
        # Built INSIDE the boundary on purpose. The manifest format is
        # opteryx-core's, and this service resolves its own copy of it - one whose
        # builder has moved on would otherwise raise here and cost the caller the
        # dataset listing.
        manifest = _postgres_stats_manifest(relation, row_count, size, column_stats)
        if manifest is None:
            return None
        # Positional (no field ids), which is how `PostgresConnector` decodes it.
        data = manifest.to_parquet()
        path = _stats_manifest_path(bucket, workspace, schema_name, table_name)
        output = file_io.new_output(path).create()
        output.write(data)
        output.close()
        # The PATH, not just success: the caller records it on the dataset
        # document so `Dataset.describe` - and through it OData and the Studio -
        # can find these statistics.
        return path
    except Exception as exc:
        # The MESSAGE, not just the type. This log is the only trace a failed
        # write leaves - the listing still succeeds - and `(RuntimeError)` on its
        # own sent two rounds of diagnosis at the deployment instead of at the
        # manifest. Nothing here is a credential: the config never reaches this
        # function and the exception comes from the parquet writer.
        logger.warning(
            "catalog sync: statistics manifest not written for %s.%s (%s: %s)",
            schema_name,
            table_name,
            type(exc).__name__,
            exc,
        )
        return None


# DATE32's ordinal is days since this date - see `_ordinal_bounds`.
_EPOCH_DATE = datetime.date(1970, 1, 1)


def _ordinal_bounds(low, high, column_type):
    """A column's `pg_stats` histogram ends as monotonic int64 ordinals.

    `ordinalize` takes the column's own value type, and what `pg_stats` hands
    over is TEXT, so each bound is coerced to the column's Python type first.
    Either end failing gives up BOTH: a min without its max is not a range, and
    a half-range is worse than none.

    DATE is the one type whose "own Python type" is not what `ordinalize`
    wants: it takes the BIND-NORMALISED integer, which for DATE32 is days since
    the epoch (verified - `DATE.ordinalize(8038)` is the identity), while the
    server hands over `1992-01-04`. So the text is parsed to a date and
    differenced against the epoch here. Worth the special case: DATE columns
    carry most of the filters a warehouse query has, and `get_value_range`
    serves DATE (its ordinal space IS its value space, as for INTEGER) so the
    bound reaches the estimator rather than being stored and ignored.

    TIMESTAMP is deliberately NOT done the same way: it would need the unit and
    zone handling to be right, and there is no timestamp column on the cluster
    this was verified against, so it would be guesswork. It keeps its "no
    bounds", and ARRAY/DECIMAL128 (which `ordinalize` refuses outright) keep
    theirs. That costs a range hint for those columns and nothing else.
    """
    if low is None or high is None or column_type is None:
        return None, None
    from opteryx.types.logical_type import LogicalCategory

    category = getattr(column_type, "category", None)
    try:
        if category is LogicalCategory.INTEGER:
            low_value, high_value = int(low), int(high)
        elif category in (LogicalCategory.FLOAT, LogicalCategory.DECIMAL):
            low_value, high_value = float(low), float(high)
        elif category in (LogicalCategory.VARCHAR, LogicalCategory.NVARCHAR):
            low_value, high_value = low, high
        elif category is LogicalCategory.BOOLEAN:
            low_value = low.lower() in ("t", "true", "1")
            high_value = high.lower() in ("t", "true", "1")
        elif category is LogicalCategory.DATE:
            # `fromisoformat` is strict about YYYY-MM-DD, which is what both
            # dialects render; anything else raises and gives up both ends,
            # the same as every other coercion failure here.
            low_value = (datetime.date.fromisoformat(low) - _EPOCH_DATE).days
            high_value = (datetime.date.fromisoformat(high) - _EPOCH_DATE).days
        else:
            return None, None
        return column_type.ordinalize(low_value), column_type.ordinalize(high_value)
    except Exception:
        return None, None


def _ndv_from_n_distinct(n_distinct: float, row_count) -> Optional[int]:
    """One column's distinct-value count, from the `pg_stats` convention.

    POSITIVE is an absolute count. NEGATIVE is a RATIO of the row count -
    PostgreSQL expresses "distinct in every row" as -1 rather than as a number
    it would have to keep in step with the table's size - so it needs the row
    count to become a number at all, and a relation whose count is unknown
    gets no NDV rather than a fabricated one. ZERO is PostgreSQL's own "not
    known", never "no distinct values".

    `_cockroach_statistics` already normalises to the positive form, so this is
    the one place either dialect has to be understood.

    An ESTIMATE in every case - ANALYZE sampled it. The caller marks it as such
    and the manifest format cannot record it as anything else.
    """
    if not n_distinct:
        return None
    if n_distinct > 0:
        return int(n_distinct)
    if not row_count or row_count <= 0:
        return None
    return max(1, int(round(-n_distinct * row_count)))


def _postgres_stats_manifest(relation_schema, row_count, size, column_stats: dict):
    """A one-row `NativeManifest` carrying a relation's statistics, or None if
    there are none.

    A `postgres://` path rather than a blob path, because this row describes a
    RELATION on a server, not a file anyone can open. The scheme says so at every
    site that renders a manifest. What it must NOT do is carry the hint-versus-law
    decision - that is `stats_are_authoritative`, which `PostgresConnector` sets
    (False) when it decodes, so a consumer can never be caught having forgotten
    to parse a prefix.

    `n_distinct` is PostgreSQL's own convention: a positive number is a count, a
    NEGATIVE one is a ratio of the row count (-1 means "distinct in every row",
    which is how it expresses a key without knowing the table's size). It is an
    ANALYZE estimate either way, so it is stored as not exact.

    MUST match `PostgresConnector._read_stats_manifest` in opteryx-core, which is
    the READER: columns addressed by POSITION in the relation's schema (no field
    ids), physical types from that same schema, and bounds in the ORDINAL dialect.
    """
    from opteryx.compiled.planner.native_manifest import NativeManifestBuilder

    if not column_stats and row_count is None:
        return None

    columns = relation_schema.columns
    builder = NativeManifestBuilder(
        tuple(column.name for column in columns),
        tuple(column.column_type.physical for column in columns),
        # BOUNDS ARE ORDINALS, because they have to be: one manifest column holds
        # every column's bound, so `ColumnType.ordinalize` maps each onto a
        # monotonic int64 - the encoding ANALYZE writes and `prune_files` reads.
        True,
        False,
    )
    # -1 is the builder's UNKNOWN; a relation the server has no count for is not
    # an empty one.
    row = builder.add_file(
        f"postgres://{relation_schema.name}",
        "POSTGRES",
        -1 if row_count is None else row_count,
        size or 0,
    )
    # ZERO-BASED, and that is not a detail: these columns carry no
    # catalog-assigned field id, so the reader keys them by POSITION in the
    # load-time schema. A column with no statistics is simply left unset, which
    # keeps every later column on its own position.
    for position, column in enumerate(columns):
        stats = column_stats.get(column.name)
        if stats is None:
            continue
        if row_count:
            # avg_width is bytes per value; times the rows is the column's size,
            # the same quantity a parquet manifest records as an uncompressed size.
            builder.set_counts(
                row,
                position,
                null_count=round(stats.null_frac * row_count),
                uncompressed_size=int(stats.avg_width * row_count),
            )
        low, high = _ordinal_bounds(stats.low, stats.high, column.column_type)
        if low is not None:
            builder.set_ordinal_bound(row, position, True, low)
            builder.set_ordinal_bound(row, position, False, high)
        # ESTIMATE, flagged as such. Not exact is what keeps this out of the one
        # accessor whose answer a consumer may treat as a BOUND (it prunes, and it
        # answers DISTINCT without reading); as an estimate it only reaches
        # costing, where a bad number buys a worse plan, never a wrong answer.
        ndv = _ndv_from_n_distinct(stats.n_distinct, row_count)
        if ndv is not None:
            builder.set_distinct_count(row, position, ndv, False)
    return builder.build({})


def _sort_order_entry(relation_schema, ordered_columns) -> list:
    """`[(column, descending), ...]` in the shape `_sort_orders` already writes.

    One shape for both kinds of source, because there is one reader: odata reports
    `ordered`/`orderBy` off `sort-orders`, and `opteryx_catalog` loads the same
    field back as `metadata.sort_orders` for the engine's own
    `information_schema.tables`. A projected relation must therefore be spelled
    exactly as an Iceberg one - `order-id`, `fields`, `source-id`, `name`,
    `direction` - or it reads as no order at all.

    ALL OR NOTHING against the bound schema, and that is the load-bearing rule
    rather than tidiness. A key column the engine's bind did not return is not a
    column this listing can name, and it is the shape CockroachDB puts in front
    of us twice over: a table with no declared primary key gets a HIDDEN `rowid`,
    and a hash-sharded index prepends a hidden computed shard column. Both are
    real primary key columns and neither appears in `SELECT *`. Emitting the rest
    of the key without them claims the table is ordered by `(customer, day)` when
    it is actually ordered by `(shard, customer, day)` - rows interleaved by a
    hash nobody can see. A prefix is not a weaker version of that order; it is a
    different one, so there is nothing safe to project and this returns [].
    """
    ordered_columns = list(ordered_columns or [])
    if not ordered_columns:
        return []

    position_by_name = {
        column.name: position
        for position, column in enumerate(relation_schema.columns, start=1)
    }
    fields = []
    for column_name, descending in ordered_columns:
        position = position_by_name.get(column_name)
        if position is None:
            return []
        fields.append(
            {
                "source-id": position,
                "name": column_name,
                "direction": "desc" if descending else "asc",
            }
        )
    return [{"order-id": 0, "fields": fields}]


def _postgres_sort_order(
    relation_schema, flavour, keys, clustered, key_directions, column_stats
) -> list:
    """The order a bound relation's rows are actually IN, if the server keeps one.

    The two engines answer this from opposite ends, and the difference is not a
    detail of where the fact is stored.

    CockroachDB has no heap. Every row lives in the primary index, so the primary
    key IS the physical order - maintained on every write, true without
    qualification, and free to state. It needs no corroboration and cannot decay.

    PostgreSQL stores rows in a heap in no order at all. `CLUSTER` rewrites the
    heap once and every insert after it lands wherever there is space, so the
    `indisclustered` flag records a rewrite that HAPPENED rather than a property
    that HOLDS. It is therefore checked against `pg_stats.correlation`, ANALYZE's
    own measurement of how well the heap still matches that column's order, and a
    table whose correlation has decayed - or which nobody has ANALYZEd, so there
    is no measurement - projects no order. A stale claim of sortedness is the one
    kind of wrong answer this field can produce.

    Only the LEADING column is corroborated. `correlation` is single-column and
    there is nothing in `pg_stats` that measures a composite order, so a
    multi-column CLUSTER is accepted on the strength of its first column - which
    is the column a range scan actually depends on, and the one whose decay makes
    the whole order useless.
    """
    if flavour == COCKROACHDB:
        primary_key = keys.primary_key if keys is not None else ()
        return _sort_order_entry(
            relation_schema,
            [(column, key_directions.get(column, False)) for column in primary_key],
        )

    if not clustered:
        return []
    leading = clustered[0][0]
    correlation = getattr(column_stats.get(leading), "correlation", None)
    if correlation is None or abs(correlation) < _CLUSTERED_CORRELATION_FLOOR:
        return []
    return _sort_order_entry(relation_schema, clustered)


def _postgres_columns(relation_schema, nullability: dict, keys, table) -> list:
    """A bound PostgreSQL relation's columns in the catalog's stored spelling.

    `str(ColumnType)` IS the canonical display spelling (draken owns it), so a
    projected column renders exactly as the engine renders it in SHOW COLUMNS.
    DECIMAL additionally carries precision and scale as fields, which is what
    `_stored_type_display` reads back; the string already includes them, the
    fields are for readers that key on the numbers.

    A column missing from `nullability` - the catalog lookup failed, or the
    relation gained a column between the two queries - stays nullable, which is
    the permissive answer rather than an invented constraint.

    `keys` adds the two facts a constraint gives away, spelled kebab-case
    alongside `element-type`, and both ABSENT rather than false when they do not
    apply - the same rule the rest of this document follows, so a reader can
    tell "not a key" from "keys were not collected".

    `primary-key` is the column's ONE-BASED POSITION IN THE KEY, not a boolean.
    For a composite key the order is the fact worth having - it is the order the
    rows are stored in on an engine that clusters by the primary index - and a
    boolean per column throws it away.

    `remote-type` is the column's OID on the SERVER, and it is what lets the engine
    plan this relation without asking the server anything. It is not derivable from
    `type` in the direction that matters: `text`, `varchar`, `bpchar` and `name` all
    bind to VARCHAR, and the wire decoder is chosen by OID, so a stored VARCHAR alone
    would make the engine guess and decode some relations as the wrong thing. The
    server's typmod is deliberately NOT stored - the only thing the engine reads it
    for is a NUMERIC's precision and scale, which are written as fields of their own
    just below, and recording the same fact twice lets the two disagree.

    `unique` means distinct in every row, which is the form the planner can use:
    a column carrying it has an exact NDV of the relation's non-null row count,
    where `pg_stats.n_distinct` only ever offers an ANALYZE estimate. See
    `_RelationKeys` for why a composite key's members do not get it.
    """
    primary_key = keys.primary_key if keys is not None else ()
    unique_columns = keys.unique_columns if keys is not None else frozenset()

    columns = []
    for position, column in enumerate(relation_schema.columns, start=1):
        column_type = column.column_type
        entry = {
            "id": position,
            "name": column.name,
            "type": str(column_type),
            "nullable": nullability.get(column.name, True),
        }
        logical = column_type.logical
        if logical is not None and logical.kind.name == "DECIMAL":
            entry["precision"] = int(logical.precision)
            entry["scale"] = int(logical.scale)
        if column.name in primary_key:
            entry["primary-key"] = primary_key.index(column.name) + 1
        if column.name in unique_columns:
            entry["unique"] = True
        entry["remote-type"] = table.column_oid(column)
        columns.append(entry)
    return columns


def _namespaces(metastore) -> list:
    """Every namespace in the external catalog, dotted.

    Tier 1's `Metastore` surface has per-namespace table listing but no
    namespace enumeration (WORKSPACE_CATALOG_RESOLUTION.md §5 flags exactly
    this as its open verification item), so this prefers a `list_collections`
    if the installed opteryx-iceberg has grown one and otherwise walks
    pyiceberg's own `list_namespaces` on the wrapped catalog handle. When the
    method lands upstream this falls to the first branch with no change here.
    """
    lister = getattr(metastore, "list_collections", None)
    if callable(lister):
        return [str(entry) for entry in lister()]

    catalog = getattr(metastore, "_catalog", None)
    if catalog is None:  # pragma: no cover - defensive
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="this deployment's catalog client cannot enumerate namespaces",
        )

    found = []
    frontier = [()]
    for _ in range(MAX_NAMESPACE_DEPTH):
        if not frontier:
            break
        children = []
        for parent in frontier:
            for entry in catalog.list_namespaces(parent):
                namespace = tuple(entry)
                found.append(".".join(namespace))
                children.append(namespace)
        frontier = children
    return found


def _stored_columns(relation_schema) -> list:
    """An external table's schema in the catalog's own stored spelling.

    `IcebergDataset.schema()` already renders types into Opteryx's display
    vocabulary (`BIGINT`, `VARCHAR`, `DECIMAL(38, 9)`), which is exactly what
    `_stored_type_display` reads back out - so a projected column renders
    identically to one this catalog owns, and odata's `$metadata` needs no
    special case for a stub.

    Field ids come from Iceberg where it has them. The positional fallback is
    for a catalog that does not, and is only ever used to key this same
    document's own statistics.
    """
    columns = []
    for position, column in enumerate(getattr(relation_schema, "columns", None) or [], start=1):
        entry = {
            "id": getattr(column, "id", None) or position,
            "name": column.name,
            "type": column.type,
            "nullable": bool(getattr(column, "nullable", True)),
        }
        for attribute, key in (
            ("element_type", "element-type"),
            ("precision", "precision"),
            ("scale", "scale"),
        ):
            value = getattr(column, attribute, None)
            if value is not None:
                entry[key] = value
        columns.append(entry)
    return columns


def _table_facts(dataset) -> dict:
    """Everything the TABLE METADATA alone can answer - no manifest read.

    This is the cheap tier, and it is most of the answer. Loading a table for
    its schema already fetches its metadata document, and that document
    carries the snapshot summary (row count, file count, total size, delete
    counts), the last-updated time, the sort order and the partition spec.
    Computing any of those from manifests instead would be paying for numbers
    already in hand.

    It is also ALL of it, deliberately. Per-column min/max lives in the
    manifests, one read per table on top of this, and nothing in the product
    consumes it - so the projection does not pay for it. See `_dataset_detail`
    for the rest of that reasoning.

    Every field is independently optional: a foreign catalog that omits one
    yields None for it and nothing else changes.
    """
    facts: dict = {"summary": None, "last_modified_ms": None, "sort_orders": [], "partitions": []}

    try:
        metadata = dataset.metadata
    except Exception:
        metadata = None

    try:
        snapshot = dataset.snapshot()
    except Exception:
        snapshot = None
    if snapshot is not None:
        facts["summary"] = getattr(snapshot, "summary", None)
        facts["last_modified_ms"] = getattr(snapshot, "timestamp_ms", None)

    if metadata is None:
        return facts

    # The dataset's own snapshot carries only the counters opteryx names, and those leave
    # out the delete files'; the metadata's has every one.
    try:
        facts["summary"] = metadata.current_snapshot().summary
    except Exception:
        pass

    # `last-updated-ms` covers metadata-only commits (a schema change, a
    # property edit) that write no snapshot, so it is the better answer where
    # both exist.
    facts["last_modified_ms"] = (
        getattr(metadata, "last_updated_ms", None) or facts["last_modified_ms"]
    )

    try:
        facts["sort_orders"] = _sort_orders(metadata, dataset)
    except Exception:
        facts["sort_orders"] = []
    try:
        facts["partitions"] = _partition_columns(metadata)
    except Exception:
        facts["partitions"] = []
    return facts


def _default_of(entries, default_id, id_attribute):
    """The entry a `default-*-id` points at, or the only sensible fallback."""
    entries = list(entries or [])
    if not entries:
        return None
    if default_id is not None:
        for entry in entries:
            if getattr(entry, id_attribute, None) == default_id:
                return entry
    return entries[0]


def _sort_orders(metadata, dataset) -> list:
    """The table's sort order, in the shape odata already understands.

    `normalize_sort_order` accepts Iceberg's own sort-order object and will
    resolve a column by `source-id` - but resolving an id to a NAME costs a
    schema-document read, which a stub has no schema document to satisfy. So
    the column name is resolved HERE, from the schema this call already holds,
    and written alongside the id. odata then reports `ordered` and `orderBy`
    for an external table with no extra read at all.

    An unsorted table has one sort order with no fields; it yields [] rather
    than an entry claiming an order it does not have.
    """
    order = _default_of(
        getattr(metadata, "sort_orders", None),
        getattr(metadata, "default_sort_order_id", None),
        "order_id",
    )
    fields = list(getattr(order, "fields", None) or []) if order is not None else []
    if not fields:
        return []

    try:
        name_by_id = {
            getattr(column, "id", None): column.name for column in dataset.schema().columns
        }
    except Exception:
        name_by_id = {}

    written = []
    for field in fields:
        source_id = getattr(field, "source_id", None)
        direction = getattr(field, "direction", None)
        entry = {
            "source-id": source_id,
            "direction": str(getattr(direction, "value", direction) or "asc").lower(),
        }
        name = name_by_id.get(source_id)
        if name:
            entry["name"] = name
        transform = getattr(field, "transform", None)
        if transform is not None:
            entry["transform"] = str(transform)
        written.append(entry)
    return [{"order-id": getattr(order, "order_id", None), "fields": written}]


def _partition_columns(metadata) -> list:
    """The names of the table's partition fields, in spec order."""
    spec = _default_of(
        getattr(metadata, "partition_specs", None),
        getattr(metadata, "default_spec_id", None),
        "spec_id",
    )
    fields = list(getattr(spec, "fields", None) or []) if spec is not None else []
    return [field.name for field in fields if getattr(field, "name", None)]


def _summary_int(summary, key):
    """One Iceberg snapshot-summary number, or None.

    Summary values are strings by the Iceberg spec, and the summary itself is
    optional on a snapshot - a table that has never been written to has no
    current snapshot at all. Every one of those is "we do not know", which is
    a different answer from zero and is stored as an absent key.
    """
    if summary is None:
        return None
    try:
        raw = summary.get(key)
    except Exception:
        return None
    if raw is None:
        return None
    try:
        return int(raw)
    except TypeError, ValueError:
        return None


def _dataset_detail(metastore, identifier: str) -> dict:
    """What one external table projects to.

    **Everything here is free.** Loading a table hands back its metadata
    document, and that one document carries the schema, the snapshot summary
    (row count, data-file count, total size, delete counts), the last-updated
    time, the sort order and the partition spec. So the whole cost of
    projecting a table is the load itself - one round trip - and the whole
    refresh is one `list_tables` per namespace plus one load per table.

    What is deliberately NOT collected is per-column min/max, null counts and
    column sizes. Those live in the manifests: a further read per table that
    scales with the table's file COUNT rather than its size, and is unbounded
    on a table with many small files. Nothing in the product reads them -
    odata needs columns for `$metadata` and takes ordering from `sort-orders`,
    and queries resolve live statistics through the engine's own connector -
    so they would be a cost with no reader. If something ever needs them they
    are a `dataset.scan()` away, and they belong behind their own opt-in
    rather than in the refresh everyone runs.

    No data file is opened at any point, and none ever was: the manifest tier
    this used to include read Iceberg manifests, not Parquet.

    Independently degradable. A table whose schema cannot be spelled still
    projects its counts; a catalog exposing no metadata document still
    projects its schema. Raises only when the table could not be loaded at
    all, which the caller counts: a refresh where NO table loads is an
    unreachable catalog, not a catalog of unreadable tables.
    """
    dataset = metastore.load_dataset(identifier)

    columns = []
    try:
        columns = _stored_columns(dataset.schema())
    except Exception as exc:
        # A type Tier 1 does not model (nested/complex) raises here. The table
        # is still real and still listable; it just has no schema we can
        # spell. Nothing about the exception is logged beyond its type - a
        # catalog's error text can echo back configuration.
        logger.info("catalog sync: no projectable schema for a dataset (%s)", type(exc).__name__)

    detail: dict = {}
    if columns:
        detail["schema"] = columns

    facts = _table_facts(dataset)

    if facts["last_modified_ms"]:
        # The field odata's $metadata already reads for last-modified, spelled
        # the way the native path spells it.
        detail["timestamp_ms"] = int(facts["last_modified_ms"])
    if facts["sort_orders"]:
        detail["sort_orders"] = facts["sort_orders"]
    if facts["partitions"]:
        detail["partition_columns"] = facts["partitions"]
    # Absent from an opteryx-iceberg that does not read it, whose opteryx-catalog may not
    # accept it either.
    description = getattr(getattr(dataset, "metadata", None), "description", None)
    if description:
        detail["description"] = description

    statistics: dict = {}
    for key, field in (
        ("total-records", "row-count"),
        ("total-data-files", "data-file-count"),
        ("total-files-size", "total-file-size-bytes"),
        ("total-delete-files", "delete-file-count"),
        ("total-position-deletes", "position-delete-count"),
        ("total-equality-deletes", "equality-delete-count"),
    ):
        value = _summary_int(facts["summary"], key)
        if value is not None:
            statistics[field] = value
    if "row-count" in statistics:
        # `total-records` still counts the rows that delete files have removed.
        # opteryx-catalog's `table_detail` lists a written table the same way.
        statistics["row-count"] -= statistics.get("position-delete-count", 0)
    if statistics:
        detail["statistics"] = statistics

    return detail


def _external_projection(metastore, stub_lib) -> tuple:
    """`(entries, notes)` for every table the external catalog lists.

    A dataset is addressed `collection.dataset`, split left-anchored from the
    fully-qualified name: `a.b.people` is dataset `b.people` in collection `a`,
    matching how the rest of Opteryx parses a qualified name.

    The qualified name is BUILT here from the namespace and the table name,
    rather than assumed to arrive qualified. That is the fix: opteryx-iceberg's
    `list_datasets` returns bare names (`identifier[-1]`, deliberately - see its
    docstring), so a table came back as `space_missions`, failed the old
    `"." not in text` guard, and was skipped. Silently, and for every table in
    every namespace: a catalog full of tables synced as `listed: 0`, which reads
    exactly like an empty catalog. This module's own test double returns
    QUALIFIED names, which is why the suite passed over it - hence the strip
    below, which tolerates both by removing only the namespace the table was
    listed under.

    `notes` carries what the numbers alone would hide: how many tables were
    listed but could not be opened, and so project a name with no new detail.
    """
    entries = []
    notes = {"listed": 0, "unreadable": 0}

    for namespace in _namespaces(metastore):
        prefix = str(namespace)
        for identifier in metastore.list_datasets(namespace):
            raw = str(identifier)
            bare = raw[len(prefix) + 1 :] if raw.startswith(prefix + ".") else raw
            text = f"{prefix}.{bare}"
            collection, name = text.split(".", 1)
            notes["listed"] += 1
            try:
                detail = _dataset_detail(metastore, text)
            except Exception as exc:
                notes["unreadable"] += 1
                logger.info("catalog sync: dataset could not be opened (%s)", type(exc).__name__)
                entries.append((collection, name, {stub_lib.RETAIN_DETAIL: True}))
                continue
            entries.append((collection, name, detail))

    return entries, notes


def _unreachable(exc: Exception) -> HTTPException:
    """The external catalog didn't answer - 504 for a timeout, else 502.

    The wording is load-bearing: the refresh writes nothing until the listing
    is complete, so a caller can be told without hedging that their stored
    dataset list is exactly as it was.
    """
    timed_out = isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.lower()
    return HTTPException(
        status_code=(status.HTTP_504_GATEWAY_TIMEOUT if timed_out else status.HTTP_502_BAD_GATEWAY),
        detail=(
            "the catalog did not answer in time; the stored dataset list is unchanged"
            if timed_out
            else "the catalog could not be reached; the stored dataset list is unchanged"
        ),
    )


# ---------------------------------------------------------------------------
# Rate limiting for the connection tests
#
# The pre-creation test is a credential oracle: it answers "does this secret
# work" for an arbitrary address, to every active member of any billing
# account. A cap is not optional on that.
#
# In-process and per-instance, which is an honest approximation rather than a
# guarantee: N instances allow N times the rate. It is a brake on scripted
# abuse from one caller, not a quota, and a real quota belongs in a shared
# store if this ever needs to be one. Keyed by identity, not by IP - the
# identity is what the token proves.
# ---------------------------------------------------------------------------

TEST_RATE_LIMIT = 10
TEST_RATE_WINDOW_SECONDS = 60

_rate_lock = threading.Lock()
_rate_calls: Dict[str, Any] = {}


def _check_rate_limit(identity: str) -> None:
    now = time.monotonic()
    with _rate_lock:
        calls = _rate_calls.get(identity)
        if calls is None:
            calls = deque()
            _rate_calls[identity] = calls
        while calls and now - calls[0] > TEST_RATE_WINDOW_SECONDS:
            calls.popleft()
        if len(calls) >= TEST_RATE_LIMIT:
            retry_after = int(TEST_RATE_WINDOW_SECONDS - (now - calls[0])) + 1
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="too many connection tests; try again shortly",
                headers={"Retry-After": str(retry_after)},
            )
        calls.append(now)
        # Bound the map: identities that stopped testing should not accumulate.
        if len(_rate_calls) > 1024:
            for key in [k for k, v in _rate_calls.items() if not v]:
                _rate_calls.pop(key, None)


def _require_active_account_member_anywhere(db, identity: str) -> None:
    """The draft test's tier: an active member of ANY billing account.

    Wider than owner-of-one-workspace, and worth naming as such - but not a
    real widening, since everyone in that set can create a throwaway workspace
    and reach the workspace-scoped test anyway. What it does exclude is a
    bearer token with no account membership at all.

    Uses the same `members` collection-group query as
    `billing_accounts.find_existing_membership`, and so is served by the same
    composite index on (identity ASC, status ASC), declared in opteryx-infra
    `firestore-terraform/main.tf` as `members_identity_status`.
    """
    try:
        found = (
            db.collection_group("members")
            .where("identity", "==", identity)
            .where("status", "==", "active")
            .stream()
        )
        # `member_is_person`, not merely "has an active row": a service
        # account holds a real active member row - that is what puts its usage
        # on a bill - and a machine identity must not reach a credential
        # oracle. Same test the other any-active-member checks make.
        for snapshot in found:
            if member_is_person(snapshot.to_dict() or {}):
                return
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: account store",
        ) from exc
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Caller is not an active member of any billing account",
    )


def _pg_client():
    """opteryx-core's `pg_query_text_rows`, or None if this core predates it.

    The same lazy-import indirection as `_iceberg_metastore_class` and
    `_kms_lib`, and for the same reason: a deployment missing an optional piece
    must still serve every other route. Returns None rather than raising because
    its one caller turns absence into a probe RESULT, not an HTTP error.
    """
    try:
        from opteryx.operators._operators import pg_query_text_rows
    except Exception:
        return None
    return pg_query_text_rows


def _probe_postgres(config: dict) -> dict:
    """Open the customer's PostgreSQL server and list its schemas.

    Always conclusive, unlike an ambient Iceberg probe: this connects with the
    very credential the engine will use, so a pass here is a pass there.

    `assert_safe_host` runs INSIDE the factory, before anything connects, and is
    what `assert_safe_uri` does for an Iceberg catalog - the SSRF question is the
    same when the address is a host and a port rather than a URL. It is inside
    the factory so a refusal is classified by `probe` like any other failure
    instead of escaping as a 500.

    The client is opteryx-core's native one, resolved late through `_pg_client`:
    a deployment whose core predates the PostgreSQL connector reports
    `unsupported` rather than failing, matching `_has_postgres`'s capability
    answer.
    """
    pg_query_text_rows = _pg_client()
    if pg_query_text_rows is None:
        return {
            "ok": False,
            "error_code": "unsupported",
            "upstream_status": None,
            "latency_ms": 0,
            "conclusive": True,
        }

    connection = {
        "host": config.get("host"),
        "port": int(config.get("port") or 5432),
        "dbname": config.get("dbname"),
        "user": config.get("user"),
        "password": config.get("password") or "",
        "sslmode": config.get("sslmode") or "require",
        "timeout_s": PROBE_TIMEOUT_SECONDS,
    }

    # Filled by `_list` and read after the probe: `probe` owns the result shape,
    # and what answered at the other end is only knowable from inside the one
    # place that has an open connection.
    seen = {}

    def _list():
        assert_safe_host(
            connection["host"],
            "that address is not reachable from Opteryx - the server must be at a "
            "public address",
        )
        rows = pg_query_text_rows(
            connection,
            "SELECT nspname FROM pg_catalog.pg_namespace ORDER BY 1",
            [],
        )
        # After the listing, never before: a test that fails must fail on the
        # thing it came to check, and `version()` must not be what reports a
        # bad password.
        seen["identity"] = read_server_identity(pg_query_text_rows, connection)
        return [row[0] for row in rows]

    result = probe(_list, None, conclusive=True)
    identity = seen.get("identity")
    if result.get("ok") and identity:
        # What the caller does with this: shows it, and - for a SAVED binding -
        # records it, so the workspace can be marked without connecting again.
        result["server_flavour"] = identity.flavour
        result["server_label"] = identity.label
        result["server_version"] = identity.version
    return result


def _firestore_connector_class():
    """opteryx-core's Firestore connector, or None on a core that predates it."""
    try:
        from opteryx.connectors.firestore_connector import FirestoreConnector
    except ImportError:
        return None
    return FirestoreConnector


class _UpstreamStatus(Exception):
    """A Firestore HTTP refusal, re-raised with the status `classify` reads.

    The connector wraps every HTTP failure in one DatasetReadError whose text
    says "refused" for a 403 - which `classify` would read as `unreachable`.
    The status is on the urllib error it chains from, so it is lifted out
    rather than leaving the code to be guessed from the wording."""

    def __init__(self, status_code: int):
        super().__init__(f"upstream status {status_code}")
        self.status_code = status_code


def _firestore_failure(exc: BaseException) -> BaseException:
    """`exc` as something `classify` reads correctly."""
    import urllib.error

    cause = exc
    while cause is not None:
        if isinstance(cause, urllib.error.HTTPError):
            return _UpstreamStatus(cause.code)
        if isinstance(cause, urllib.error.URLError):
            return ConnectionError("unreachable")
        cause = cause.__cause__
    return exc


def _service_account_key_problem(text: str) -> bool:
    """True when `text` cannot be a service-account key. Checked before the
    connector sees it: google-auth's complaint about a malformed key is a
    ValueError that `classify` would report as `unsupported`, and a key that
    is not a key is a credential failure. The text is never echoed."""
    try:
        info = json.loads(text)
    except ValueError:
        return True
    return not (
        isinstance(info, dict)
        and info.get("type") == "service_account"
        and info.get("client_email")
        and info.get("private_key")
    )


def _probe_firestore(config: dict, auth_mode: str) -> dict:
    """List the database's top-level collections, as the 2.4 result object.

    `listCollectionIds` names collections without reading a document, so a test
    costs the customer nothing billable. The list is returned WHOLE and
    unfiltered by the binding's `collections` allowlist - the editor is choosing
    that allowlist from it. Owner-tier callers only: see
    `list_firestore_collections` for why this never runs on the open draft
    route.

    No address to SSRF-check: the connector only ever speaks to Google's fixed
    endpoint. Ambient is inconclusive for the usual reason - this runs as
    control's identity, and the query engine reads as its own.
    """
    connector_class = _firestore_connector_class()
    if connector_class is None:
        return {
            "ok": False,
            "error_code": "unsupported",
            "upstream_status": None,
            "latency_ms": 0,
            "conclusive": True,
        }
    credentials = config.get("credentials") or None
    if credentials is not None and (
        not isinstance(credentials, str) or _service_account_key_problem(credentials)
    ):
        return {
            "ok": False,
            "error_code": "auth_failed",
            "upstream_status": None,
            "latency_ms": 0,
            "conclusive": True,
        }

    seen = {}

    def _list():
        try:
            gateway = connector_class(
                project=config.get("project"),
                database=config.get("database") or "(default)",
                credentials=credentials,
                timeout_s=PROBE_TIMEOUT_SECONDS,
            )
            seen["collections"] = gateway.list_collection_ids()
        except Exception as exc:  # noqa: BLE001 - reclassified, then re-raised
            raise _firestore_failure(exc) from exc
        return seen["collections"]

    result = probe(_list, None, conclusive=(auth_mode != "ambient"))
    if result.get("ok"):
        result["checked"] = "collections_listed"
        result["collections"] = list(seen.get("collections") or [])
        result["collection_count"] = len(result["collections"])
    return result


# How far a test looks for a table to open. Each namespace and each table is a round trip.
_TEST_NAMESPACES = 10
_TEST_TABLES = 5


def _check_iceberg_files(metastore, namespaces: list) -> bool:
    """Whether the customer's credential read the start of a table's file.

    False when there was none to read with it: no table, or none with data. A table that will not load is passed
    over, since a catalog may list ones of other formats, unless none of them loads.
    """
    from opteryx.exceptions import DatasetReadError
    from opteryx_iceberg import NoFileCredential
    from opteryx_iceberg import NoGoogleAccount

    tables = (
        f"{namespace}.{table}"
        for namespace in namespaces[:_TEST_NAMESPACES]
        for table in metastore.list_datasets(namespace)
    )
    failure = None
    loaded = False
    for identifier in itertools.islice(tables, _TEST_TABLES):
        try:
            dataset = metastore.load_dataset(identifier)
        except Exception as exc:
            failure = exc
            continue
        loaded = True
        try:
            if dataset.check_files():
                return True
        except NoGoogleAccount as exc:
            raise FilesUnreadable("no_google_account") from exc
        except NoFileCredential as exc:
            raise FilesUnreadable("no_file_credential") from exc
        except DatasetReadError as exc:
            upstream = getattr(exc.__cause__, "status", None)
            code = {301: "wrong_region", 403: "files_refused"}.get(upstream, "internal")
            raise FilesUnreadable(code, upstream) from exc
    if failure is not None and not loaded:
        raise failure
    return False


def _probe_binding(
    kind: str, config: dict, auth_mode: str, workspace: str, google_account: Optional[str]
) -> dict:
    """Run one test against `config`, as the 2.4 result object.

    An Iceberg catalog is opened as the engine opens it, as `google_account` where Google
    is concerned. Before the workspace exists there is no account, and a Google catalog
    cannot be tested: `no_google_account`, with nothing sent. The uri is handed to the probe
    so its SSRF pre-flight runs BEFORE pyiceberg is allowed to open anything.
    """
    if kind not in KNOWN_CATALOG_KINDS and kind not in HOUSE_KINDS:
        return {
            "ok": False,
            "error_code": "unsupported",
            "upstream_status": None,
            "latency_ms": 0,
            "conclusive": True,
        }
    if kind == "postgres":
        return _probe_postgres(_normalized_config(kind, config))
    if kind == "firestore":
        return _probe_firestore(config, auth_mode)
    if auth_mode == "ambient" and google_account is None:
        return {
            "ok": False,
            "error_code": "no_google_account",
            "upstream_status": None,
            "latency_ms": 0,
            "conclusive": True,
        }
    metastore_class = _iceberg_metastore_class()
    opened = []

    def _list():
        opened.append(
            metastore_class(workspace=workspace, google_service_account=google_account, **config)
        )
        return _namespaces(opened[0])

    def _check_files(namespaces):
        return _check_iceberg_files(opened[0], namespaces)

    return probe(
        _list,
        config.get("uri"),
        conclusive=True,
        check_files=_check_files,
    )


def _record_server_identity(workspace: str, flavour: str | None, version: str | None) -> None:
    """Store what answered, if this deployment's library can hold it.

    Best-effort by design: it annotates a workspace as a side effect of an
    operation the caller came to do for another reason, so it must never be
    what fails one. An opteryx-catalog too old to have the writer simply does
    not record - the UI then marks the workspace by its kind, exactly as it did
    before any of this existed.
    """
    if not workspace or workspace == "draft":
        return
    try:
        writer = getattr(_binding_lib(), "record_server_identity", None)
        if writer is None:
            # SAID, not merely skipped. This degrade is invisible from outside:
            # the refresh succeeds, the workspace keeps being marked by its
            # kind, and nothing anywhere explains why a CockroachDB server
            # still reads as PostgreSQL. One line naming the missing piece is
            # the difference between a diagnosable no-op and a mystery.
            logger.info(
                "catalog: server identity not recorded for %s - this "
                "opteryx-catalog has no record_server_identity; the workspace "
                "stays marked by its binding kind",
                workspace,
            )
            return
        writer(_catalogs_db(), workspace, flavour=flavour, version=version)
    except Exception as exc:  # noqa: BLE001 - never fails the caller's operation
        logger.info("catalog: server identity not recorded (%s)", type(exc).__name__)


def _audit_test(identity: str, target: str, kind: str, result: dict) -> None:
    """Actor, target, kind, outcome. Never the config, never the address."""
    logger.audit(
        {
            "event": "workspace.catalog_connection_tested",
            "actor": identity,
            "target": target,
            "kind": kind,
            "ok": bool(result.get("ok")),
            "error_code": result.get("error_code"),
            "conclusive": result.get("conclusive"),
        }
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def clear_catalog_binding_for(name: str) -> bool:
    """Remove a binding, for the creation path's rollback. Returns whether one went.

    Separate from the DELETE route because that route is an authorization
    surface - owner-only, audited as a user action. This is compensation for a
    write the same request just made, and has neither an actor to check nor a
    user action to record.
    """
    return bool(_binding_lib().clear_catalog_binding(_catalogs_db(), name))


def read_binding_kind(name: str) -> Optional[str]:
    """The kind currently bound to `name`, or None if it is on Opteryx storage.

    Exists so workspace creation can honour its own idempotency contract: a
    repeat PUT carrying the same catalog block is a no-op, one carrying a
    different KIND is a conflict. Never a silent overwrite, because the type is
    fixed for the workspace's lifetime; never a silent ignore, because a caller
    who asked for Iceberg and got Opteryx storage has to be told.
    """
    try:
        binding = _binding_lib().read_catalog_binding(_catalogs_db(), name)
    except KeyError:
        return None
    if not binding:
        return None
    return getattr(binding, "kind", None) or None


def validate_and_write_binding(
    name: str,
    body: "CatalogBindingRequest",
    identity: str,
) -> int:
    """Validate a binding and persist it. Returns the binding version.

    Shared by `PUT /v1/workspaces/{name}/catalog` and by workspace CREATION,
    which must write the block in the same request that makes the workspace -
    the type is fixed for the workspace's lifetime, so a second call that could
    fail independently would leave a workspace that was meant to be Iceberg
    existing as an Opteryx-storage one, repairable only by deleting it.

    It is one function rather than two because of what it handles: the raw
    secret. That discipline - in memory only, encrypted once, never logged, an
    ambient binding refused if it carries one at all - is not a thing to have
    two copies of.

    Raises HTTPException with the same statuses the PUT route documents.
    """
    if body.kind not in KNOWN_CATALOG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown catalog kind {body.kind!r}, must be one of {sorted(KNOWN_CATALOG_KINDS)}",
        )
    if body.auth.mode not in AUTH_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown auth mode {body.auth.mode!r}, must be one of {sorted(AUTH_MODES)}",
        )
    # The mode must be one THIS kind offers, not merely one that exists. A kind
    # with no ambient form (postgres authenticates with a password) would
    # otherwise be written with no credential and fail later, in the worker,
    # at the first query - far from the request that caused it.
    # `.get`: an unknown kind is not this check's to refuse. The binding writers
    # have already rejected it above; the unsaved-connection test route reports
    # it as an `unsupported` RESULT, and must still reach that line.
    offered_modes = AUTH_MODES_BY_KIND.get(body.kind)
    if offered_modes is not None and body.auth.mode not in offered_modes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"catalog kind {body.kind!r} does not support auth mode "
            f"{body.auth.mode!r}; it offers {sorted(offered_modes)}",
        )

    ciphertext = None
    kms_key = None
    if body.auth.mode == "stored":
        if not body.auth.secret or not body.auth.inject_as:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="auth mode 'stored' requires both `secret` and `inject_as`",
            )
        kms_key = get_config(CATALOG_KMS_KEY_CONFIG)
        if not kms_key:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="stored credentials are not enabled on this deployment "
                f"({CATALOG_KMS_KEY_CONFIG} is not configured)",
            )
        ciphertext = _kms_lib().encrypt_secret(body.auth.secret, kms_key)
    elif body.auth.secret is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="auth mode 'ambient' must not carry a secret - ambient means the "
            "engine's own identity",
        )

    _refuse_unsupported_iceberg_config(body)
    _ensure_google_account(name, body.kind, body.config)

    try:
        return _binding_lib().write_catalog_binding(
            _catalogs_db(),
            name,
            kind=body.kind,
            config=_normalized_config(body.kind, body.config),
            auth_mode=body.auth.mode,
            ciphertext=ciphertext,
            kms_key=kms_key,
            inject_as=body.auth.inject_as,
            preserve_sql_case=body.preserve_sql_case,
            updated_by=identity,
        )
    except ValueError as exc:
        # InvalidCatalogBinding subclasses ValueError; its messages carry no
        # config values by that module's contract.
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/v1/workspaces/{name}/catalog")
def get_catalog_binding(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """The workspace's binding, ciphertext redacted; kind "native" if unbound."""
    if name in IMPLICIT_WORKSPACES:
        # Answered without touching a store or resolving authority, because
        # neither can change the answer. Before this, these two 404'd for every
        # caller including their own owners: the check below reads stored
        # grants, and a reserved workspace can never have one (see
        # IMPLICIT_WORKSPACES). The UI's catalog-mark fallback treats a 404 as
        # "not looked up yet" and never caches it, so the two names were
        # re-requested on every page load, forever, to be refused again.
        #
        # Nothing here is privileged: it is a constant, and these workspaces'
        # existence is already public - opteryx_access declares them, odata's
        # service document special-cases them, and every session holds an
        # implicit grant on them.
        return {"workspace": name, "bound": False, "kind": NATIVE_BINDING_KIND}

    identity, _ = extract_identity_and_scopes_from_claims(claims)
    ws = _get_workspace_or_404(_get_firestore_client(), name)

    # READ tier, not ownership. Which catalog backs a workspace is part of what
    # the workspace IS - a reader needs it to know whether they are querying
    # Iceberg or Opteryx storage - and gating it on whole-workspace ownership
    # refused every reader the workspace had, plus every workspace that has no
    # owner at all. The account listing has always reported the same facts
    # (`_catalog_summary`) to any active member of the paying account, so
    # owner-only here was never a coherent boundary; it was a stricter answer
    # to a question the listing was already answering.
    #
    # What IS owner-only is the part that can address the far end: `config`
    # carries host/port/user/dbname and `auth.kms_key` names the key wrapping
    # the password. Those stay behind `is_owner` below. `ciphertext` remains
    # returned to nobody, ever.
    is_owner = _is_workspace_owner(name, identity)
    if not is_owner and not can_read_workspace(_catalogs_db(), name, identity):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_NOT_FOUND_OR_NOT_VISIBLE,
        )

    binding = _binding_lib().read_catalog_binding(_catalogs_db(), name)
    if binding is None:
        return {"workspace": name, "bound": False, "kind": NATIVE_BINDING_KIND}
    payload = {
        "workspace": name,
        "bound": True,
        "kind": binding.kind,
        "config": binding.config,
        # ciphertext is NEVER returned - mode and key name only
        "auth": {
            "mode": binding.auth_mode,
            "kms_key": binding.kms_key,
            "inject_as": binding.inject_as,
        },
        "preserve_sql_case": binding.preserve_sql_case,
        "version": binding.version,
        "updated_at_ms": binding.updated_at_ms,
        "updated_by": binding.updated_by,
        # When the dataset list was last projected into Firestore, and how
        # many names it held. Both absent (null) means "never refreshed" -
        # which is a fact a UI must be able to state, because a refresh
        # control with no "last refreshed" beside it gets pressed repeatedly
        # just to find out whether it needed pressing. getattr, not attribute
        # access: an opteryx-catalog old enough to lack these fields should
        # degrade to "never refreshed", not 500 the whole GET.
        "listing_synced_at_ms": getattr(binding, "listing_synced_at_ms", None),
        "listing_count": getattr(binding, "listing_count", None),
        # What answered at the other end, last time anything connected. `kind`
        # is the CONNECTOR - a dozen engines speak the postgres wire protocol -
        # so this is the only field that can say the workspace is really
        # pointed at CockroachDB. An observation, never authority: null means
        # nobody has connected yet (or this deployment's library cannot hold
        # it), and a UI must fall back to the kind rather than guess.
        "server_flavour": getattr(binding, "server_flavour", None),
        "server_label": server_label_for(getattr(binding, "server_flavour", None) or None)
        if getattr(binding, "server_flavour", None)
        else None,
        "server_version": getattr(binding, "server_version", None),
        # Whether Opteryx may write to a connected Iceberg catalog, for readers too: it
        # decides whether their own INSERT is refused. Set with ALTER WORKSPACE, not
        # here. Null for any other kind, and when this deployment's opteryx-catalog is
        # too old to report it - which is "cannot say", never "off".
        "writes": getattr(binding, "allow_writes", None) if binding.kind == "iceberg" else None,
        # The engine only reads catalogs on AWS, whatever `writes` says. For readers too,
        # who are not shown the `config` that would tell them.
        "writes_supported": not binding.config.get("aws") if binding.kind == "iceberg" else None,
        # The account to grant access to, in the customer's own Google project. Null where
        # the engine would not use it.
        "google_service_account": binding.google_service_account
        if _may_use_google_account(binding.kind, binding.config)
        else None,
        # The saved settings have yet to pass a test. For readers too: it is why their
        # queries fail.
        "pending": bool(ws.get(CONNECTION_PENDING_PROPERTY)),
    }

    if not is_owner:
        # Same keys, emptied - not absent. A reader and an owner get one shape,
        # so no client needs to branch on which it is holding, and a field that
        # is null because it was withheld reads the same as one that is null
        # because nothing has been recorded. Both mean "you cannot act on this
        # from here".
        payload["config"] = None
        payload["auth"] = {"mode": payload["auth"]["mode"], "kms_key": None, "inject_as": None}
        payload["updated_by"] = None
        payload["server_version"] = None
        payload["google_service_account"] = None

    return payload


@router.put("/v1/workspaces/{name}/catalog")
def put_catalog_binding(
    name: str,
    body: CatalogBindingRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Create or replace the workspace's binding. See the module docstring
    for the precondition order and the secret-handling contract."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_workspace_has_owner(name)
    _require_workspace_owner(ws, identity, name)

    try:
        existing = _binding_lib().read_catalog_binding(_catalogs_db(), name)
    except KeyError:
        existing = None

    # A house kind is never CHOSEN here - it is bound by hand - but a workspace
    # already bound to one is edited through this route like any other.
    house_edit = (
        body.kind in HOUSE_KINDS and existing is not None and existing.kind == body.kind
    )
    if body.kind not in KNOWN_CATALOG_KINDS and not house_edit:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown catalog kind {body.kind!r}, must be one of "
            f"{sorted(KNOWN_CATALOG_KINDS)}",
        )
    if body.auth.mode not in AUTH_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown auth mode {body.auth.mode!r}, must be one of {sorted(AUTH_MODES)}",
        )
    # The mode must be one THIS kind offers, not merely one that exists. A kind
    # with no ambient form (postgres authenticates with a password) would
    # otherwise be written with no credential and fail later, in the worker,
    # at the first query - far from the request that caused it.
    # `.get`: an unknown kind is not this check's to refuse. The binding writers
    # have already rejected it above; the unsaved-connection test route reports
    # it as an `unsupported` RESULT, and must still reach that line.
    offered_modes = AUTH_MODES_BY_KIND.get(body.kind)
    if offered_modes is not None and body.auth.mode not in offered_modes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"catalog kind {body.kind!r} does not support auth mode "
            f"{body.auth.mode!r}; it offers {sorted(offered_modes)}",
        )

    ciphertext = None
    kms_key = None
    # An edit that leaves the credential alone sends no secret - the UI cannot
    # send one back, because it never had it. The saved ciphertext carries over
    # unread, but only to the same kind, setting, address and account: a key that
    # was delivered as `token` is not silently re-delivered somewhere else.
    if _keeps_saved_secret(existing, body):
        _refuse_secret_elsewhere(existing, body)
        ciphertext = existing.ciphertext
        kms_key = existing.kms_key
    elif body.auth.mode == "stored":
        if not body.auth.secret or not body.auth.inject_as:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="auth mode 'stored' requires both `secret` and `inject_as`",
            )
        kms_key = get_config(CATALOG_KMS_KEY_CONFIG)
        if not kms_key:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="stored credentials are not enabled on this deployment "
                f"({CATALOG_KMS_KEY_CONFIG} is not configured)",
            )
        # the one and only handoff of the raw secret; nothing before or after
        # this line stores or logs it
        ciphertext = _kms_lib().encrypt_secret(body.auth.secret, kms_key)
    elif body.auth.secret is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="auth mode 'ambient' must not carry a secret - ambient means the "
            "engine's own identity",
        )

    _refuse_unsupported_iceberg_config(body)
    _ensure_google_account(name, body.kind, body.config)

    try:
        version = _binding_lib().write_catalog_binding(
            _catalogs_db(),
            name,
            kind=body.kind,
            config=_normalized_config(body.kind, body.config),
            auth_mode=body.auth.mode,
            ciphertext=ciphertext,
            kms_key=kms_key,
            inject_as=body.auth.inject_as,
            preserve_sql_case=body.preserve_sql_case,
            updated_by=identity,
        )
    except ValueError as exc:
        # InvalidCatalogBinding subclasses ValueError; its messages carry no
        # config values by that module's contract.
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # kind + version only - never config, never anything from `auth`
    logger.audit(
        {
            "event": "workspace.catalog_binding_updated",
            "actor": identity,
            "workspace": name,
            "kind": body.kind,
            "version": version,
        }
    )
    return {"workspace": name, "bound": True, "kind": body.kind, "version": version}


@router.delete("/v1/workspaces/{name}/catalog")
def delete_catalog_binding(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Remove the binding, reverting the workspace to the native catalog."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_workspace_owner(ws, identity, name)

    try:
        removed = _binding_lib().clear_catalog_binding(_catalogs_db(), name)
    except KeyError as exc:
        # WorkspaceNotFound subclasses KeyError: governance knows the name but
        # the catalogs database has no $properties doc for it.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found in catalog store"
        ) from exc

    if removed:
        logger.audit(
            {
                "event": "workspace.catalog_binding_cleared",
                "actor": identity,
                "workspace": name,
            }
        )
    return {"workspace": name, "bound": False, "kind": "native", "removed": removed}


@router.post("/v1/workspaces/{name}/catalog/sync")
def sync_catalog_dataset_list(
    name: str,
    analyze: bool = False,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Re-list the workspace's external catalog into stub dataset documents.

    Owner-or-admin, not owner-only: the request carries nothing, so an admin
    can refresh and diagnose a listing without being able to change where the
    workspace's data comes from. See the module docstring for the tiering rule
    and for why nothing may call this on a user's behalf.

    Order matters. Every external round trip happens before the first write,
    so an unreachable catalog leaves the stored listing exactly as it was and
    the 502/504 can say so without hedging.

    What it costs the customer's catalog: one `list_tables` per namespace,
    then one table load per TABLE for its schema, then a manifest read per
    table for row counts and column bounds. That is a great deal more than
    the name-only listing this started as, and it is the reason the
    user-initiated-only rule is not a preference. Schema is there because
    odata's `$metadata` emits nothing for a dataset with no resolvable
    columns - a name-only stub was visible in the service document and
    invisible to Excel and Power BI.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_owner_or_admin(ws, identity, name)

    catalogs_db = _catalogs_db()
    binding = _binding_lib().read_catalog_binding(catalogs_db, name)
    if binding is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="this workspace's datasets are listed by Opteryx already; there is no "
            "external catalog to refresh from",
        )

    # Resolve the stub writer before the external calls: a deployment that
    # cannot write the projection should say 501 rather than bill the
    # customer's catalog for a listing it will then throw away.
    stub_lib = _stub_lib()

    started = time.perf_counter()
    try:
        # Dispatch by kind HERE, at the one caller, rather than inside
        # `_metastore_for`: a PostgreSQL server has no metastore handle to return,
        # so the projection is a different function, not a different constructor.
        if binding.kind == "postgres":
            listing, notes = _postgres_projection(binding, stub_lib, name, analyze=analyze)
        elif binding.kind == "firestore":
            listing, notes = _firestore_projection(binding, stub_lib, name)
        else:
            listing, notes = _external_projection(_metastore_for(binding, name), stub_lib)
    except HTTPException:
        raise
    except Exception as exc:
        raise _unreachable(exc) from exc

    # Every table listed and not one of them would open: that is a catalog
    # that has gone away between the listing and the reads, not a catalog of
    # unreadable tables. Writing the projection here would report a
    # successful refresh for a run that learned nothing.
    if notes["listed"] and notes["unreadable"] == notes["listed"]:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="the catalog listed its tables but none of them could be read; the "
            "stored dataset list is unchanged",
        )

    if notes.get("server_flavour"):
        # After the projection has been judged sound, not before: a refresh that
        # is about to 502 has not established anything worth recording.
        _record_server_identity(name, notes["server_flavour"], notes.get("server_version"))

    try:
        result = stub_lib.sync_stub_datasets(catalogs_db, name, listing)
    except KeyError as exc:
        # WorkspaceNotFound subclasses KeyError: governance knows the name but
        # the catalogs database has no $properties doc for it.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found in catalog store"
        ) from exc
    except ValueError as exc:
        # InvalidCatalogBinding subclasses ValueError; a malformed listing
        # raises plain ValueError. Neither message carries config values.
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    duration_ms = int((time.perf_counter() - started) * 1000)

    # Counts only - never a dataset name, never anything from the binding's
    # config or auth.
    logger.audit(
        {
            "event": "workspace.catalog_dataset_list_synced",
            "actor": identity,
            "workspace": name,
            "added": result.added,
            "removed": result.removed,
            "updated": result.updated,
            "total": result.total,
            "unreadable": notes["unreadable"],
            "unanalyzed": notes.get("unanalyzed", 0),
            "analyzed": notes.get("analyzed", 0),
            "duration_ms": duration_ms,
        }
    )
    return {
        "workspace": name,
        "added": result.added,
        "removed": result.removed,
        "total": result.total,
        "synced_at_ms": result.synced_at_ms,
        "duration_ms": duration_ms,
        # Beyond the four the UI renders today. `updated` is a stub whose
        # schema or statistics moved while its name did not - invisible in
        # added/removed, and the whole point of collecting detail at all.
        # `unreadable` is the coverage this run did NOT achieve: tables listed
        # but not openable, which project a name and keep whatever detail an
        # earlier run stored.
        "updated": result.updated,
        "unreadable": notes["unreadable"],
        # How many listed relations the SOURCE holds no per-column statistics
        # for, and how many this call ANALYZEd. A relation with none plans on its
        # row count alone; `analyze=true` is the whole fix, and saying so here is
        # what stops a workspace sitting un-analyzed while every refresh reports
        # success. Absent for kinds that do not distinguish the two.
        **(
            {"unanalyzed": notes["unanalyzed"], "analyzed": notes["analyzed"]}
            if "unanalyzed" in notes
            else {}
        ),
    }


@router.post("/v1/catalog-connections/test")
def test_draft_catalog_connection(
    body: CatalogTestRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Test settings that are not saved.

    The primary test, because the catalog choice is permanent: a wrong address
    or an unusable credential has to surface while it can still be corrected,
    not at the first query against a workspace that can only be thrown away.

    An owner editing a workspace names the `workspace`, whose Google account is then used,
    and whose saved secret is if none is sent (`_saved_secret_for_test`).

    `ok: false` is a 200. The request succeeded; the CATALOG failed, and
    squeezing that into an HTTP status makes the caller guess whether a 401
    came from us or from them.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    _require_active_account_member_anywhere(
        _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)")),
        identity,
    )
    _check_rate_limit(identity)

    # A house kind is tested only through the owner-tier
    # `/v1/workspaces/{name}/catalog/collections`. Here, ambient would run as
    # CONTROL's identity against any project a caller names - control can read
    # our own Firestore databases, so any account member could list them.
    if body.kind in HOUSE_KINDS:
        result = {
            "ok": False,
            "error_code": "unsupported",
            "upstream_status": None,
            "latency_ms": 0,
            "conclusive": True,
        }
        _audit_test(identity, "draft", body.kind, result)
        return result

    if body.auth.mode not in AUTH_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown auth mode {body.auth.mode!r}, must be one of {sorted(AUTH_MODES)}",
        )
    # The mode must be one THIS kind offers, not merely one that exists. A kind
    # with no ambient form (postgres authenticates with a password) would
    # otherwise be written with no credential and fail later, in the worker,
    # at the first query - far from the request that caused it.
    # `.get`: an unknown kind is not this check's to refuse. The binding writers
    # have already rejected it above; the unsaved-connection test route reports
    # it as an `unsupported` RESULT, and must still reach that line.
    offered_modes = AUTH_MODES_BY_KIND.get(body.kind)
    if offered_modes is not None and body.auth.mode not in offered_modes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"catalog kind {body.kind!r} does not support auth mode "
            f"{body.auth.mode!r}; it offers {sorted(offered_modes)}",
        )

    _refuse_aws_secret_in_config(body.config)
    config = copy.deepcopy(body.config)
    target = "draft"
    if body.auth.mode == "stored":
        secret = body.auth.secret
        if not secret and body.workspace:
            secret = _saved_secret_for_test(body, identity)
            target = body.workspace
        if not secret or not body.auth.inject_as:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="auth mode 'stored' requires both `secret` and `inject_as`",
            )
        # The one and only use of the raw secret: into the config that is
        # handed to the probe, and nowhere else. Nothing below reads it back.
        _inject(config, body.auth.inject_as, secret)
    elif body.auth.secret is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="auth mode 'ambient' must not carry a secret - ambient means the "
            "engine's own identity",
        )

    google_account = None
    if body.workspace and _may_use_google_account(body.kind, config):
        # The account opens whatever the workspace was granted, so only for who owns it.
        ws = _get_workspace_or_404(_get_firestore_client(), body.workspace)
        _require_workspace_owner(ws, identity, body.workspace)
        google_account = _google_account(body.workspace)
        target = body.workspace

    # Not the saved binding, so not its name: here it is only a label.
    result = _probe_binding(body.kind, config, body.auth.mode, "draft", google_account)
    _audit_test(identity, target, body.kind, result)
    return result


@router.post("/v1/workspaces/{name}/catalog/test")
def test_saved_catalog_connection(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Test the binding this workspace already has. Body is ignored.

    Owner-or-admin: the request carries nothing, and diagnosing a workspace is
    not the same authority as changing one. A stored credential is decrypted
    for the probe and never leaves this process.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_owner_or_admin(ws, identity, name)
    _check_rate_limit(identity)

    binding = _binding_lib().read_catalog_binding(_catalogs_db(), name)
    if binding is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="this workspace's tables are stored by Opteryx; there is no external "
            "catalog to test",
        )

    # All the way down: a secret injected into a nested mapping must not reach the binding.
    config = copy.deepcopy(dict(binding.config))
    if binding.auth_mode == "stored":
        try:
            plaintext = _kms_lib().decrypt_secret(binding.ciphertext, binding.kms_key)
        except HTTPException:
            raise
        except Exception:
            # A credential that cannot be decrypted IS a failed test, reported
            # in the same shape as any other failure rather than as a 5xx.
            result = {
                "ok": False,
                "error_code": "auth_failed",
                "upstream_status": None,
                "latency_ms": 0,
                "conclusive": True,
            }
            _audit_test(identity, name, binding.kind, result)
            return result
        _inject(config, binding.inject_as, plaintext.decode("utf-8"))

    result = _probe_binding(
        binding.kind, config, binding.auth_mode, name, binding.google_service_account
    )
    if result["ok"] and ws.get(CONNECTION_PENDING_PROPERTY):
        set_connection_pending(name, False)
    if result.get("server_flavour"):
        # The test just connected to the workspace's own server, so this is the
        # cheapest true answer anyone will get. The draft test cannot do this:
        # there is no workspace yet to annotate.
        _record_server_identity(name, result["server_flavour"], result.get("server_version"))
    _audit_test(identity, name, binding.kind, result)
    return result


@router.post("/v1/workspaces/{name}/catalog/collections")
def list_firestore_collections(
    name: str,
    body: CatalogTestRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Test UNSAVED settings for a Firestore-bound workspace and list its collections.

    What the editor's collection picker is filled from, and its Test button: the
    result is the 2.4 object plus `collections`, every top-level collection id
    in the database the body names, unfiltered.

    Owner-only, and only on a workspace already bound to Firestore, because of
    what ambient means here: control's own identity listing a project the
    caller names. On the open draft route that would hand every account member
    the collection names of every database control can read, ours included.
    Here it is held by someone who could already point this workspace at that
    project and query it, so it grants nothing new.

    The credential: a secret in the body is used for this one probe and never
    stored. A stored-mode body with NO secret uses the saved one - an edit that
    is only changing the project or the collections must not need the key
    pasted again just to see the list.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_workspace_owner(ws, identity, name)
    _check_rate_limit(identity)

    binding = _binding_lib().read_catalog_binding(_catalogs_db(), name)
    if binding is None or binding.kind != "firestore" or body.kind != "firestore":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="collections are listed only for a workspace bound to Firestore",
        )
    if body.auth.mode not in AUTH_MODES_BY_KIND["firestore"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown auth mode {body.auth.mode!r}, must be one of "
            f"{sorted(AUTH_MODES_BY_KIND['firestore'])}",
        )
    if not isinstance(body.config.get("project"), str) or not body.config.get("project"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="a Firestore connection needs `project`",
        )

    config = dict(body.config)
    # Never from the body's config: a credential arrives as `auth.secret` or
    # not at all, so the plain-text settings cannot smuggle one past the rules.
    config.pop("credentials", None)
    if body.auth.mode == "stored":
        if body.auth.secret:
            config["credentials"] = body.auth.secret
        elif binding.auth_mode == "stored" and binding.ciphertext:
            try:
                plaintext = _kms_lib().decrypt_secret(binding.ciphertext, binding.kms_key)
            except HTTPException:
                raise
            except Exception:
                result = {
                    "ok": False,
                    "error_code": "auth_failed",
                    "upstream_status": None,
                    "latency_ms": 0,
                    "conclusive": True,
                }
                _audit_test(identity, name, "firestore", result)
                return result
            config["credentials"] = plaintext.decode("utf-8")
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="auth mode 'stored' needs a `secret` - this workspace has none saved",
            )
    elif body.auth.secret is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="auth mode 'ambient' must not carry a secret - ambient means the "
            "engine's own identity",
        )

    result = _probe_firestore(config, body.auth.mode)
    _audit_test(identity, name, "firestore", result)
    return result
