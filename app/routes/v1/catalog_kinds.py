"""`GET /v1/catalog-kinds` - what this deployment can do, and what each kind wants.

The single source of truth for three facts a UI cannot hardcode without going
stale (WORKSPACE-CATALOG-DESIGN.md 2.3):

1. **Which kinds exist**, so `KNOWN_CATALOG_KINDS` in `workspace_catalog.py` is
   DERIVED from this table rather than kept beside it. There were already two
   hardcoded kind tables in the system - this one and the worker's - and they
   answer genuinely different questions (a NAME is valid here; a name maps to
   CODE there, which is the security boundary the resolution design draws). A
   third copy, in JavaScript, is the one that would rot silently, so the
   frontend holds none.
2. **What config fields a kind expects**, so a form can render itself. These
   are rendering HINTS and never validation: control passes `config` to the
   catalog library verbatim, and validating it against `fields` would break
   the arbitrary-nested-dict contract the day pyiceberg grows a key. The
   raw-JSON editor on the other end is the authority.
3. **What this deployment can actually do.** The 501s in `workspace_catalog.py`
   - a too-old opteryx-catalog, a missing kms extra, an unset `CATALOG_KMS_KEY`,
   no opteryx-iceberg - are otherwise discoverable only by attempting a write.
   Under the immutability rule that write is part of CREATING a workspace, so
   someone would fill in a name, a member list and a credential only to be told
   at submit that this deployment cannot store credentials. The create form
   reads this first.

**This route must never itself 501.** It is what REPORTS the 501s, so every
capability probe below is written to answer False rather than to raise.

`ambient_identity` is not a secret - it is the identity a customer has to
allowlist for their own Firestore database, and without it ambient mode is
undocumentable in-product.

Tier: any bearer token. It is per-deployment static, carries nothing about any
workspace, and is not workspace-scoped.
"""

import hashlib
import json
from typing import Any
from typing import Dict

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Request
from fastapi import Response
from fastapi import status

from app.auth.deps import require_bearer_token
from opteryx_shared_services.config import get_config

router = APIRouter()

# The identity the ENGINE presents when a Firestore binding uses auth mode "ambient". An
# Iceberg one uses the workspace's own Google account (app/workspace_google_accounts.py).
# Unset simply omits the field; the UI then says "Opteryx's identity" without
# naming it, which is worse but not broken.
AMBIENT_IDENTITY_CONFIG = "CATALOG_AMBIENT_IDENTITY"

# Mirrors opteryx_catalog.binding.RESERVED_CONFIG_KEYS. Sent so a config editor
# can refuse these before a round trip; the library rejects them regardless.
RESERVED_CONFIG_KEYS = ["workspace", "connector", "prefix"]

# Config keys whose VALUES a UI must never echo back into a readable field.
# Advisory, and deliberately so: the authority on what is secret is the auth
# block, not a name match. This exists so a raw-JSON editor can mask what it
# renders rather than having to know pyiceberg's vocabulary.
SENSITIVE_CONFIG_KEYS = [
    "token",
    "credential",
    "password",
    "secret",
    "api_key",
    "aws.secret-access-key",
]


# ---------------------------------------------------------------------------
# The kind table. One entry. It grows one deliberate line at a time, and the
# worker's KINDS table grows with it - they are checked against each other by
# nothing but review, which is the trade the resolution design accepted when
# it refused to put an import path in the registry.
# ---------------------------------------------------------------------------

_ICEBERG_CATALOG_TYPE = {
    "path": "catalog_type",
    "label": "Catalog type",
    "type": "enum",
    "options": ["rest"],
    "default": "rest",
    "required": True,
}


def _aws_provider(service: str, label: str, fields: list, setup: list) -> dict:
    """An AWS catalog, read with an access key the customer makes for Opteryx."""
    return {
        "provider": service,
        "label": label,
        "note": "AWS charges you for data that leaves AWS.",
        "setup": setup,
        # `{path}` is that setting's value: the address is never typed.
        "derives": {"uri": f"https://{service}.{{aws.region}}.amazonaws.com/iceberg"},
        "fields": [
            _ICEBERG_CATALOG_TYPE,
            *fields,
            {
                "path": "aws.access-key-id",
                "label": "Access key ID",
                "type": "string",
                "required": True,
                "pattern": "[A-Za-z0-9]+",
                "placeholder": "AKIAIOSFODNN7EXAMPLE",
            },
        ],
        "auth_modes": [
            {
                "mode": "stored",
                "label": "Store an access key",
                "inject_as_options": [
                    {
                        "path": "aws.secret-access-key",
                        "label": "Secret access key",
                        "after": "aws.access-key-id",
                    }
                ],
                "inject_as_default": "aws.secret-access-key",
                "inject_as_custom": False,
            },
        ],
    }


# opteryx-core's COMMERCIAL_REGION, which is what refuses any other when a table is read.
_AWS_REGION = r"(?!cn-)[a-z]{2}-[a-z]+-[0-9]{1,2}"

# Which Iceberg catalog, asked first. The one with no `derives` is the kind's own form, and
# what a binding is when no other matches it. `pattern` must match the whole value, and
# `fills` names the settings its groups are copied to.
ICEBERG_PROVIDERS = [
    _aws_provider(
        "glue",
        "AWS Glue",
        [
            {
                "path": "aws.region",
                "label": "AWS region",
                "type": "string",
                "required": True,
                "pattern": _AWS_REGION,
                "placeholder": "us-east-1",
                "help": "The tables' files must be in this region too.",
            },
            {
                "path": "warehouse",
                "label": "AWS account ID",
                "type": "string",
                "required": True,
                # AWS names a catalog inside the account `<account>:<catalog>`.
                "pattern": "[0-9]{12}(?::.+)?",
                "placeholder": "111122223333",
            },
        ],
        [
            "Create an access key in AWS for Opteryx to read with.",
            "Allow it glue:GetCatalog, glue:GetDatabase, glue:GetDatabases, glue:GetTable and "
            "glue:GetTables, and s3:GetObject on the tables' files. Opteryx only reads, so it "
            "needs nothing that can change them.",
        ],
    ),
    _aws_provider(
        "s3tables",
        "Amazon S3 Tables",
        [
            {
                "path": "warehouse",
                "label": "Table bucket ARN",
                "type": "string",
                "required": True,
                "pattern": f"arn:aws:s3tables:({_AWS_REGION}):[0-9]{{12}}:bucket/[a-z0-9-]+",
                "fills": ["aws.region"],
                "placeholder": "arn:aws:s3tables:us-east-1:111122223333:bucket/my-bucket",
            },
        ],
        [
            "Create an access key in AWS for Opteryx to read with.",
            "Allow it s3tables:GetTableBucket, s3tables:GetNamespace, s3tables:ListNamespaces, "
            "s3tables:ListTables, s3tables:GetTable, s3tables:GetTableMetadataLocation and "
            "s3tables:GetTableData. Opteryx only reads, so it needs nothing that can change "
            "the tables.",
        ],
    ),
    {"provider": "rest", "label": "Another REST catalog"},
]

CATALOG_KINDS = [
    {
        "kind": "iceberg",
        "label": "Apache Iceberg",
        "sublabel": "REST catalog",
        "icon": "catalog-iceberg",
        "description": (
            "Your own Iceberg REST catalog. Opteryx queries it; your catalog stays in "
            "charge of the tables."
        ),
        "docs_url": "https://opteryx.dev/",
        "providers": ICEBERG_PROVIDERS,
        "fields": [
            _ICEBERG_CATALOG_TYPE,
            {
                "path": "uri",
                "label": "Catalog address",
                "type": "url",
                "required": True,
                "placeholder": "https://biglake.googleapis.com/iceberg/v1/restcatalog",
            },
            {
                "path": "warehouse",
                "label": "Warehouse",
                "type": "string",
                "required": True,
                "placeholder": "bl://projects/.../catalogs/...",
            },
            {
                "path": "auth.type",
                "label": "Auth type",
                "type": "string",
                "required": False,
                "placeholder": "google",
            },
            {
                "path": "auth.google.scopes",
                "label": "Google auth scopes",
                "type": "string_list",
                "required": False,
            },
        ],
        "auth_modes": [
            {
                "mode": "ambient",
                "label": "Use a Google account made for this workspace",
                "help": (
                    "Opteryx makes the account when the workspace is created. Grant it "
                    "access in your catalog. No secret is stored."
                ),
            },
            {
                "mode": "stored",
                "label": "Store a credential",
                "inject_as_options": [
                    {"path": "token", "label": "Bearer token"},
                    {"path": "credential", "label": "OAuth2 client credential"},
                ],
                "inject_as_default": "token",
                "inject_as_custom": True,
            },
        ],
    },
    {
        "kind": "postgres",
        "label": "PostgreSQL",
        "sublabel": "Your own server",
        "icon": "catalog-postgres",
        "description": (
            "A PostgreSQL server you run. Opteryx reads its tables directly; the server "
            "stays in charge of the data."
        ),
        "docs_url": "https://opteryx.dev/",
        # `dsn` is the ONE field here that is not a PostgresConnector keyword.
        # Control expands it into host/port/dbname/user/sslmode/schema before
        # anything is stored or connected (app/postgres_dsn.py), so a binding
        # written from it is indistinguishable from one typed field by field.
        # It is listed first because it is how people actually hold a server in
        # their head; the fields under it are the same answer, spelled out, and
        # a value in one of them overrides what the string said.
        "fields": [
            {
                "path": "dsn",
                "label": "Connection string",
                "type": "string",
                "required": False,
                "expands": ["host", "port", "dbname", "user", "sslmode", "schema"],
                "placeholder": "postgres://user@db.example.com:5432/app",
                "help": (
                    "If you have a connection string to your database, enter it here - "
                    "otherwise you can enter the details below."
                ),
            },
            {
                "path": "host",
                "label": "Host",
                "type": "string",
                "required": True,
                "requires_one_of": ["host", "dsn"],
                "placeholder": "db.example.com",
            },
            {
                "path": "port",
                "label": "Port",
                "type": "number",
                "required": False,
                "default": 5432,
            },
            {
                "path": "dbname",
                "label": "Database",
                "type": "string",
                "required": True,
                "requires_one_of": ["dbname", "dsn"],
            },
            {
                "path": "user",
                "label": "User",
                "type": "string",
                "required": True,
                "requires_one_of": ["user", "dsn"],
            },
            {
                "path": "sslmode",
                "label": "TLS",
                "type": "enum",
                "options": ["require", "verify-full", "disable"],
                "default": "require",
                "required": False,
            },
            {
                "path": "schema",
                "label": "Default schema",
                "type": "string",
                "required": False,
                "default": "public",
                "placeholder": "public",
            },
        ],
        # No ambient mode: the connector authenticates with a password, so there
        # is no "Opteryx's own identity" form of this binding to offer. The
        # credential is always stored and always injected at `password`, which is
        # the connector's own constructor keyword - nothing else would reach it.
        "auth_modes": [
            {
                "mode": "stored",
                "label": "Store the password",
                # `after` places it in the FIELD list, next to `user` - the
                # password is another part of the connection, not a separate
                # subject, and this kind has no auth choice to put it under.
                "inject_as_options": [
                    {"path": "password", "label": "Password", "after": "user"}
                ],
                "inject_as_default": "password",
                "inject_as_custom": False,
            },
        ],
    },
]

# Kinds the house binds by hand and nobody can CHOOSE. They are never offered
# at creation - the chooser reads `kinds`, and `KNOWN_CATALOG_KINDS` (what the
# create path and the open draft test accept) is derived from that list alone.
# What they get is the rest of the lifecycle: a workspace already bound to one
# can be edited and tested like any other, so the descriptor still has to say
# what its form looks like. Firestore is bound by
# opteryx-catalog/scripts/bind_firestore_workspace.py.
HOUSE_CATALOG_KINDS = [
    {
        "kind": "firestore",
        "label": "Firestore",
        "sublabel": "Google Cloud",
        "icon": "catalog-firestore",
        "description": "A Firestore database. Each top-level collection reads as one dataset.",
        "docs_url": "https://opteryx.dev/",
        "fields": [
            {
                "path": "project",
                "label": "Project",
                "type": "string",
                "required": True,
                "placeholder": "my-gcp-project",
            },
            {
                "path": "database",
                "label": "Database",
                "type": "string",
                "required": False,
                "default": "(default)",
            },
            {
                # Absent means every collection, including ones added later; a
                # list means exactly those. A `collection_choice` is filled from
                # `POST /v1/workspaces/{name}/catalog/collections`, which lists
                # what the database actually holds.
                "path": "collections",
                "label": "Collections",
                "type": "collection_choice",
                "required": False,
            },
        ],
        "auth_modes": [
            {
                "mode": "ambient",
                "label": "Use Opteryx's own identity",
                "help": (
                    "Grant the identity above roles/datastore.viewer on the project. "
                    "No secret is stored."
                ),
            },
            {
                "mode": "stored",
                "label": "Store a service-account key",
                # The connector's own keyword: it builds credentials from the
                # key's JSON text, so nothing else would reach it.
                "inject_as_options": [
                    {"path": "credentials", "label": "Service-account key (JSON)"}
                ],
                "inject_as_default": "credentials",
                "inject_as_custom": False,
            },
        ],
    },
]

# Derived, never written twice. `workspace_catalog.py` imports these.
KNOWN_CATALOG_KINDS = tuple(entry["kind"] for entry in CATALOG_KINDS)
HOUSE_KINDS = tuple(entry["kind"] for entry in HOUSE_CATALOG_KINDS)

# Also derived: the auth modes each kind actually offers. A binding request is
# validated against THIS, not the global list of modes that exist somewhere.
# Iceberg offers both, so the distinction never mattered until postgres - which
# has no ambient form - arrived: an ambient postgres binding would pass a global
# check, be written with no password, and fail at query time in the worker.
AUTH_MODES_BY_KIND = {
    entry["kind"]: tuple(mode["mode"] for mode in entry["auth_modes"])
    for entry in CATALOG_KINDS + HOUSE_CATALOG_KINDS
}


# ---------------------------------------------------------------------------
# Capability probes. Each answers False rather than raising - see the module
# docstring: the route that reports the 501s must not be able to 501.
# ---------------------------------------------------------------------------


def _has_binding_lib() -> bool:
    try:
        from opteryx_catalog import binding  # noqa: F401
    except Exception:
        return False
    return True


def _has_kms_lib() -> bool:
    try:
        from opteryx_catalog.security import kms  # noqa: F401
    except Exception:
        return False
    return True


def _has_stub_lib() -> bool:
    try:
        from opteryx_catalog import stub_projection  # noqa: F401
    except Exception:
        return False
    return True


def _has_iceberg() -> bool:
    try:
        from opteryx_iceberg import IcebergMetastore  # noqa: F401
    except Exception:
        return False
    return True


def _has_aws() -> bool:
    """True when the installed opteryx-iceberg can sign for a workspace's own AWS key."""
    try:
        from opteryx_iceberg.aws import signing_service  # noqa: F401
    except Exception:
        return False
    return True


def _has_postgres() -> bool:
    """True when this deployment can open a PostgreSQL connection itself.

    The client is opteryx-core's own native one - the same code the engine's
    scan uses, so a connection this answers True for is a connection the query
    path can make. It answers False on a core release predating that connector,
    which is exactly when the connection test must report `no_catalog_client`
    rather than fail.
    """
    try:
        from opteryx.operators._operators import pg_query_text_rows  # noqa: F401
    except Exception:
        return False
    return True


def _kms_key() -> str | None:
    try:
        from app.routes.v1.workspace_catalog import CATALOG_KMS_KEY_CONFIG

        return get_config(CATALOG_KMS_KEY_CONFIG)
    except Exception:  # pragma: no cover - config layer already defaults
        return None


def _capability(available: bool, reason: str | None, message: str | None) -> dict:
    entry: Dict[str, Any] = {"available": bool(available)}
    if not available:
        entry["reason"] = reason
        entry["message"] = message
    return entry


def build_capabilities() -> dict:
    """What this deployment can do, each answer earned rather than assumed."""
    binding_ok = _has_binding_lib()
    own_catalog = _capability(
        binding_ok,
        "library_too_old",
        "Connecting your own catalog needs an opteryx-catalog release this deployment "
        "does not have yet.",
    )

    if not binding_ok:
        stored = _capability(
            False,
            "library_too_old",
            "Connecting your own catalog is unavailable on this deployment.",
        )
    elif not _has_kms_lib():
        stored = _capability(
            False,
            "no_kms_library",
            "Stored credentials are not enabled on this deployment.",
        )
    elif not _kms_key():
        stored = _capability(
            False,
            "no_kms_key",
            "Stored credentials are not enabled on this deployment.",
        )
    else:
        stored = _capability(True, None, None)

    iceberg_ok = _has_iceberg()
    # Either client makes the button meaningful. The per-kind answer lives in
    # `_probe_binding`, which reports `unsupported` for a kind it cannot open -
    # this flag only says whether the deployment can test ANY of them.
    test_connection = _capability(
        iceberg_ok or _has_postgres(),
        "no_catalog_client",
        "Testing a connection is not available on this deployment.",
    )
    # Either source can be projected into a stub listing: Iceberg through its
    # metastore, PostgreSQL through the engine's own connector binding each
    # table (`_postgres_projection`). The stub library is needed for both.
    dataset_list_sync = _capability(
        (iceberg_ok or _has_postgres()) and _has_stub_lib(),
        "no_catalog_client",
        "Refreshing the dataset list is not available on this deployment.",
    )

    return {
        "own_catalog": own_catalog,
        "stored_credentials": stored,
        "test_connection": test_connection,
        "dataset_list_sync": dataset_list_sync,
    }


def _offered_kinds() -> list:
    """The kinds, without the choice of an AWS catalog where this deployment cannot open one."""
    if _has_aws():
        return CATALOG_KINDS
    return [{k: v for k, v in entry.items() if k != "providers"} for entry in CATALOG_KINDS]


def build_descriptor() -> dict:
    document = {
        "capabilities": build_capabilities(),
        "reserved_config_keys": list(RESERVED_CONFIG_KEYS),
        "sensitive_config_keys": list(SENSITIVE_CONFIG_KEYS),
        "kinds": _offered_kinds(),
        # Forms for bindings that already exist; never a creation choice.
        "house_kinds": HOUSE_CATALOG_KINDS,
    }
    identity = get_config(AMBIENT_IDENTITY_CONFIG)
    if identity:
        document["ambient_identity"] = identity
    return document


@router.get("/v1/catalog-kinds", status_code=status.HTTP_200_OK)
def get_catalog_kinds(
    request: Request,
    response: Response,
    claims: Dict[str, Any] = Depends(require_bearer_token),
):
    """The kind descriptor and this deployment's capabilities.

    Cached privately for five minutes with an ETag over the body: it is
    per-deployment static, a create form fetches it before it can render, and
    a capability that flips does so on a deploy, not mid-session.
    """
    document = build_descriptor()
    body = json.dumps(document, sort_keys=True, separators=(",", ":"))
    etag = '"' + hashlib.sha256(body.encode("utf-8")).hexdigest()[:32] + '"'

    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED,
            headers={"ETag": etag, "Cache-Control": "private, max-age=300"},
        )

    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = "private, max-age=300"
    return document
