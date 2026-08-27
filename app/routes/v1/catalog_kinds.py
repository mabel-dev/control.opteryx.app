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
allowlist inside their own catalog, and without it ambient mode is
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

# The identity the ENGINE presents when a binding uses auth mode "ambient".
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
SENSITIVE_CONFIG_KEYS = ["token", "credential", "password", "secret", "api_key"]


# ---------------------------------------------------------------------------
# The kind table. One entry. It grows one deliberate line at a time, and the
# worker's KINDS table grows with it - they are checked against each other by
# nothing but review, which is the trade the resolution design accepted when
# it refused to put an import path in the registry.
# ---------------------------------------------------------------------------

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
        "fields": [
            {
                "path": "catalog_type",
                "label": "Catalog type",
                "type": "enum",
                "options": ["rest"],
                "default": "rest",
                "required": True,
            },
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
                "label": "Use Opteryx's own identity",
                "help": (
                    "Grant the identity above read access in your catalog. No secret is stored."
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
]

# Derived, never written twice. `workspace_catalog.py` imports this.
KNOWN_CATALOG_KINDS = tuple(entry["kind"] for entry in CATALOG_KINDS)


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
    test_connection = _capability(
        iceberg_ok,
        "no_catalog_client",
        "Testing a connection is not available on this deployment.",
    )
    dataset_list_sync = _capability(
        iceberg_ok and _has_stub_lib(),
        "no_catalog_client",
        "Refreshing the dataset list is not available on this deployment.",
    )

    return {
        "own_catalog": own_catalog,
        "stored_credentials": stored,
        "test_connection": test_connection,
        "dataset_list_sync": dataset_list_sync,
    }


def build_descriptor() -> dict:
    document = {
        "capabilities": build_capabilities(),
        "reserved_config_keys": list(RESERVED_CONFIG_KEYS),
        "sensitive_config_keys": list(SENSITIVE_CONFIG_KEYS),
        "kinds": CATALOG_KINDS,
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
