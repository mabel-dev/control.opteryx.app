"""Access Policy management endpoints."""

import csv
import datetime
import fnmatch
import io
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Response, status
from google.cloud.firestore_v1.base_query import FieldFilter

from opteryx_access import resource_matches

from app.auth.deps import extract_identity_and_scopes_from_claims, require_bearer_token
from app.core import _get_firestore_client
from app.docs import docs_metadata
from opteryx_shared_services.logging import get_logger
from app.models.policy import (
    ROLES,
    CreatePolicyRequest,
    CreatePolicyResponse,
    GenesisGrantRequest,
    GenesisGrantResponse,
    PolicyDetail,
    PolicyInfo,
    Principal,
    UpdatePolicyRequest,
    WorkspacePoliciesResponse,
    validate_pattern_does_not_target_reserved_resource,
    validate_wildcard_rule,
)

logger = get_logger()

router = APIRouter(prefix="/v1/access", tags=["Access Control"])

# Principal matching any authenticated user (see authorize.opteryx's evaluate.py).
WILDCARD_PRINCIPAL = "*"

# Characters that make a pattern segment match more than one resource (mirrors
# app.models.policy._GLOB_CHARACTERS).
_GLOB_CHARACTERS = "*?["


def _format_timestamp(timestamp) -> str | None:
    """Convert timestamp to ISO format string, or None if missing."""
    return timestamp.isoformat() if timestamp else None


def _audit_policy_change(
    event: str,
    *,
    actor: str,
    workspace: str,
    policy_id: str,
    principal: str,
    role: Optional[str] = None,
    pattern: Optional[str] = None,
    previous_role: Optional[str] = None,
    previous_pattern: Optional[str] = None,
) -> None:
    """Emit a structured, machine-parseable record of a policy mutation.

    Consumed by xb500.opteryx's log transforms to build a who/what/when
    dataset of policy changes -- so the field names here (`event`, `actor`,
    `principal`, `role`, `pattern`, ...) are a contract with that consumer,
    not just log decoration. `event` is always `policy.<created|updated|deleted>`
    so downstream filtering doesn't have to special-case each mutation kind.
    """
    payload = {
        "event": event,
        "actor": actor,
        "workspace": workspace,
        "policy_id": policy_id,
        "principal": principal,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    if role is not None:
        payload["role"] = role
    if pattern is not None:
        payload["pattern"] = pattern
    if previous_role is not None:
        payload["previous_role"] = previous_role
    if previous_pattern is not None:
        payload["previous_pattern"] = previous_pattern
    logger.audit(payload)


def _check_age_gate(claims: dict) -> None:
    """Enforce the 24h (or whatever `member_min_age_ms` is) billing-account age gate.

    `billing_eligible_at` (epoch ms) is minted by authenticate.opteryx straight from
    the caller's `billing_accounts/*/members/{identity}` row (see AUTH-1 /
    `authenticate.opteryx`'s `core.py::_lookup_billing_membership`) -- this service
    enforces it purely from the JWT, no live lookup, same as `billing_account` itself.

    Two claim shapes must NOT be rejected here:
    - `billing_eligible_at` is `None` (or the claim is absent entirely, e.g. an
      older/different token shape): the caller has no active billing-account
      membership at all -- free plan / no account. That is a normal, common state,
      not the age gate; whatever restrictions apply to free-plan usage are a
      separate concern from this check.
    - `billing_eligible_at` is a real timestamp that has already passed: the caller
      cleared the gate, nothing to enforce.

    Only a real, still-in-the-future timestamp is rejected -- someone who *has* a
    membership that hasn't reached its eligibility time yet. Matches the status code
    the existing blocked-user check below uses (400), since both are "this identity
    is not currently permitted to do this" rejections rather than a authorization
    (403) or not-found (404) case.
    """
    billing_eligible_at = claims.get("billing_eligible_at")
    if billing_eligible_at is None:
        return

    now_ms = int(time.time() * 1000)
    if now_ms < billing_eligible_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="billing account membership has not yet reached the minimum age required for this action",
        )


def _workspace_policies(db, workspace: str) -> list:
    """Every stored policy in `workspace`, as `opteryx_access.Policy` objects.

    Read WHOLE rather than filtered to the caller by a Firestore `where`, because
    the library matches principals by NORMALIZED value: a policy stored before
    principals were casefolded belongs to the identity it was written for, and an
    equality query would silently miss it. Workspaces hold a handful of policies,
    so reading them all costs nothing worth the divergence.
    """
    from opteryx_access import Policy

    coll = db.collection(workspace).document("$policies").collection("access")
    policies = []
    for doc in coll.stream():
        data = doc.to_dict() or {}
        policies.append(
            Policy(
                principal=data.get("principal", doc.id),
                role=data.get("role", "reader"),
                pattern=data.get("pattern", f"{workspace}.*"),
                policy_id=doc.id,
                workspace=workspace,
            )
        )
    return policies


def _check_workspace_access(db, workspace: str, identity: str) -> bool:
    """Whether `identity` may administer anything in this workspace.

    DECIDED BY `opteryx_access`, not here. This service issues the grants the
    engine enforces, so the two have to agree about which role may administer and
    what a pattern covers; a second implementation in this file is how they come
    apart. Three ways it had already drifted:

    - matching was bare `fnmatch`, which is case-SENSITIVE on Linux, while the
      engine's `resource_matches` casefolds both sides -- so a differently-cased
      grant was honoured by one and ignored by the other;
    - the grantable role was hardcoded `owner` rather than derived from
      `ACTION_ROLES`, so a change to who may GRANT would have moved the engine
      and left this behind;
    - `$`-prefixed engine-private patterns were not refused at all.

    Weaker than `_check_pattern_access`: it proves only that SOME administrable
    grant exists, which is the right question for "may this caller reach the
    policy endpoints" and the wrong one for "may they change this policy".
    """
    from opteryx_access import has_workspace_access

    try:
        return has_workspace_access(_workspace_policies(db, workspace), identity)
    except Exception as exc:
        logger.debug("Failed to check workspace access: %s %s", type(exc), exc)
        return False


def _check_workspace_owner_access(db, workspace: str, identity: str) -> bool:
    """Whether `identity` may export this workspace's effective permissions.

    The export lays out who can reach every dataset in the workspace in a single
    document -- a wider view than any one policy mutation -- so it is restricted
    to the group with full authority over the workspace: an administrable grant
    covering `{workspace}.*` rather than any corner of it.

    Kept distinct from `_check_workspace_access` on purpose. The two converged
    when `admin` was removed as a data role, but they answer different questions
    ("may see the policy list" vs "may see the whole access map"), and folding
    them together would silently widen the export if the first is ever relaxed.
    """
    return _check_pattern_access(db, workspace, identity, f"{workspace}.*")


def _check_pattern_access(db, workspace: str, identity: str, pattern: str) -> bool:
    """Whether `identity` may grant and revoke access covering `pattern`.

    DECIDED BY `opteryx_access.can_administer_pattern` -- see
    `_check_workspace_access` for why the decision does not live here.

    `_check_workspace_access` only proves an administrable grant exists
    *somewhere* in the workspace, which would let a grantor who owns e.g.
    "billing.*" mint grants on an unrelated pattern like "ops.*" they have no
    authority over. Mutating a policy instead requires that the caller's own
    pattern covers the one being granted, updated, or deleted, so authority
    cannot escalate outside the scope the grantor was actually given.

    Note the library does NOT treat a wildcard `*` principal as an administrator.
    That is deliberate, and stricter than the query this replaced: one
    `*`-principal owner grant would otherwise have made every authenticated user
    an administrator of the workspace. No such policy exists in production.
    """
    if not pattern:
        return False
    from opteryx_access import can_administer_pattern

    try:
        return can_administer_pattern(_workspace_policies(db, workspace), identity, pattern)
    except Exception as exc:
        logger.debug("Failed to check pattern access: %s %s", type(exc), exc)
        return False


# Privilege order, highest first -- derived from ROLES so the ranking cannot
# drift from the list used to validate incoming role values.
_ROLE_RANK = {role: len(ROLES) - index for index, role in enumerate(ROLES)}


def _find_policy_conflict(
    db, workspace: str, principal: str, pattern: str, role: str
) -> Optional[str]:
    """Check whether granting `role` on `pattern` to `principal` conflicts with a
    policy that principal already holds in this workspace.

    Two shapes of conflict are rejected:

    - The principal already has a policy on this *exact* pattern. Two separate
      policy documents for the same (principal, pattern) pair is always a bug --
      whichever role is correct should be reached by updating or revoking the
      existing policy, not by layering a second document on top of it.
    - The principal already has a policy on a pattern that is a broader ancestor
      of this one (e.g. "analytics.*" already covers "analytics.sales.q1") at a
      role that is already as privileged, or more privileged, than the one being
      requested here. The new grant would then be entirely redundant -- the
      ancestor policy already covers it. A *more* privileged role on the
      narrower pattern is legitimate (it elevates access on that one resource
      beyond the general grant) and is not flagged.

    Returns a human-readable reason if a conflict exists, else None.
    """
    new_rank = _ROLE_RANK.get(role, 0)

    access_query = (
        db.collection(workspace)
        .document("$policies")
        .collection("access")
        .where(filter=FieldFilter("principal", "in", list({principal, WILDCARD_PRINCIPAL})))
    )
    for doc in access_query.stream():
        existing_pattern = doc.get("pattern")
        existing_role = doc.get("role")
        if not existing_pattern or not existing_role:
            continue

        if existing_pattern == pattern:
            return (
                f"{principal!r} already has a {existing_role!r} policy on {pattern!r} "
                f"(policy {doc.id}) -- revoke or update that policy instead of creating a new one"
            )

        if fnmatch.fnmatch(pattern, existing_pattern) and new_rank <= _ROLE_RANK.get(existing_role, 0):
            return (
                f"{principal!r} already has {existing_role!r} via the broader pattern "
                f"{existing_pattern!r} (policy {doc.id}), which already covers {pattern!r} at an "
                f"equal or higher level -- revoke that policy first if a different role is needed here"
            )

    return None


def _lookup_user_record(identity: str) -> Optional[dict]:
    """Find the authenticate.opteryx account record for a principal identity, if any.

    Account records live at `clients/{client_id}` since authenticate.opteryx's
    2026-08 collection consolidation (see its `app/firestore_paths.py`). The
    pre-migration `auth_clients` collection is kept as a fallback only -- it's
    copied-not-moved, so it may still hold accounts that predate the migration
    and haven't been touched since -- but `users` is gone outright (confirmed
    deleted; see authenticate.opteryx's `FirestoreUserDatabase` docstring) and
    is no longer queried here.

    Email-based lookup has no single collection to query directly since email
    isn't stored on the client doc itself; it uses a collection-group query
    over every client's `identities` subcollection, mirroring register.opteryx's
    own "is this email already registered" check.

    Returns the record's fields as a dict, or None if no match exists.
    """
    db = _get_firestore_client(database="(default)")

    doc = db.collection("clients").document(identity).get()
    if doc.exists:
        return doc.to_dict() or {}

    doc = db.collection("auth_clients").document(identity).get()
    if doc.exists:
        return doc.to_dict() or {}

    identity_matches = (
        db.collection_group("identities")
        .where(filter=FieldFilter("email", "==", identity.lower()))
        .limit(1)
        .stream()
    )
    identity_doc = next(identity_matches, None)
    if identity_doc is None:
        return None

    client_doc = identity_doc.reference.parent.parent.get()
    return (client_doc.to_dict() or {}) if client_doc.exists else None


def _pattern_segments(pattern: str) -> tuple[str, Optional[str], Optional[str]]:
    """Split a dot-separated resource pattern into (workspace, collection, dataset)."""
    parts = pattern.split(".", 2)
    workspace = parts[0] if parts else ""
    collection = parts[1] if len(parts) > 1 else None
    dataset = parts[2] if len(parts) > 2 else None
    return workspace, collection, dataset


def _is_literal_segment(segment: Optional[str]) -> bool:
    """True if `segment` is present and names an exact resource (no glob chars)."""
    return bool(segment) and not any(ch in segment for ch in _GLOB_CHARACTERS)


def _dataset_collection_and_name(doc) -> tuple[Optional[str], Optional[str]]:
    """Derive a dataset/view doc's (collection, name), falling back to its path.

    Real catalog docs frequently leave `namespace`/`name` unset -- the collection
    name and dataset name live in the Firestore path instead
    (`/{workspace}/{collection}/datasets|views/{name}`). Mirrors odata.opteryx's
    own fallback for this (see `_parse_path_segments` in
    odata.opteryx/app/routes/v4/metadata.py); without it, every fully-qualified
    pattern check here would false-negative against real data.
    """
    data = doc.to_dict() or {}
    collection = data.get("namespace")
    name = data.get("name")

    if not collection or not name:
        segments = doc.reference.path.strip("/").split("/")
        for i, segment in enumerate(segments):
            if segment in ("datasets", "views"):
                if not collection and i >= 1:
                    collection = segments[i - 1]
                if not name and i + 1 < len(segments):
                    name = segments[i + 1]
                break

    return collection, name or doc.id


def _resource_exists(db, pattern: str) -> bool:
    """Check that `pattern` names a workspace/collection/dataset that actually exists.

    Mirrors odata.opteryx's own catalog lookup (see `_query_collection_group` in
    odata.opteryx's app/routes/v4/metadata.py): datasets and views are stored under
    per-workspace collections with `workspace`/`namespace`/`name` fields, queryable
    as a Firestore collection group. (The "personal" workspace has a different
    physical layout there, but `validate_pattern_does_not_target_reserved_resource`
    already rejects any pattern targeting it before this function is ever called.)

    A wildcarded segment (e.g. the "*" in "analytics.*") can't be checked for exact
    existence, so it's left unfiltered -- only the literal prefix of the pattern is
    verified. This lets a policy still be scoped broader than any single dataset
    that happens to exist today.

    Only `workspace` is filtered server-side. Stacking `namespace`/`name` equality
    filters on top of it turns this into a composite query, which Firestore
    rejects with FAILED_PRECONDITION unless a matching index has been created --
    odata.opteryx avoids this the same way (see `_query_collection_group`): filter
    by workspace alone (a single-field query, auto-indexed) and match the rest in
    Python.
    """
    workspace, collection, dataset = _pattern_segments(pattern)
    if not _is_literal_segment(workspace):
        return True

    for group in ("datasets", "views"):
        query = db.collection_group(group).where(filter=FieldFilter("workspace", "==", workspace)).limit(1000)
        for doc in query.stream():
            doc_collection, doc_name = _dataset_collection_and_name(doc)
            if _is_literal_segment(collection) and doc_collection != collection:
                continue
            if _is_literal_segment(dataset) and doc_name != dataset:
                continue
            return True

    return False


def _workspace_is_bound(db, workspace: str) -> bool:
    """Whether `workspace` is bound to an external catalog.

    A bound workspace carries a `catalog` block on its `$properties` doc (see
    opteryx-catalog's WORKSPACE_CATALOG_RESOLUTION.md) and has NO dataset docs
    in this database for `_resource_exists` to find -- its datasets live in
    the external catalog. Enforcement never needs an existence check (a grant
    is a pattern, matched against relation names at query time), so the
    create-policy pre-check skips itself for bound workspaces rather than
    round-tripping to an external catalog just to validate a grant target.

    A read failure returns False -- "can't tell" falls through to the normal
    existence check rather than silently waiving it.
    """
    if not _is_literal_segment(workspace):
        return False
    try:
        snap = db.collection(workspace).document("$properties").get()
    except Exception:
        return False
    if not snap.exists:
        return False
    return bool((snap.to_dict() or {}).get("catalog"))


def _list_workspace_datasets(db, workspace: str) -> list[tuple[str, str]]:
    """List every (collection, dataset) pair that actually exists in `workspace`.

    Same collection_group("datasets"|"views") query `_resource_exists` uses to check
    one pattern against the catalog, but collecting every match instead of stopping at
    the first -- this is what lets the effective-permissions export resolve each
    policy's pattern against real resources rather than just listing patterns.
    """
    seen: set[tuple[str, str]] = set()
    resources: list[tuple[str, str]] = []
    for group in ("datasets", "views"):
        query = db.collection_group(group).where(filter=FieldFilter("workspace", "==", workspace))
        for doc in query.stream():
            collection, name = _dataset_collection_and_name(doc)
            if not collection or not name:
                continue
            key = (collection, name)
            if key in seen:
                continue
            seen.add(key)
            resources.append(key)
    return resources


def _audit_effective_permissions_export(*, actor: str, workspace: str, row_count: int) -> None:
    """Emit a structured record of an effective-permissions export.

    Uses a distinct event name from `policy.<created|updated|deleted>` (see
    `_audit_policy_change`) since this isn't a policy mutation -- it's a read of the
    full access map for the workspace, which is worth its own audit trail entry given
    how much it reveals in one document.
    """
    logger.audit(
        {
            "event": "policy.effective_permissions_exported",
            "actor": actor,
            "workspace": workspace,
            "row_count": row_count,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
    )


@router.get(
    "/workspace/{workspace}",
    response_model=WorkspacePoliciesResponse,
    status_code=status.HTTP_200_OK,
    summary="List workspace policies",
    description="Get all access policies for a workspace. Requires owner or admin access.",
    
)
def list_workspace_policies(
    workspace: str = Path(..., description="Workspace name"),
    claims: dict = Depends(require_bearer_token),
) -> WorkspacePoliciesResponse:
    """List all policies for a workspace."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    
    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )
    
    # Check if user has access to manage policies for this workspace
    if not _check_workspace_access(db, workspace, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="insufficient permissions to view workspace policies",
        )
    
    # Query access policies stored under $policies/access
    #
    # SCOPED TO WHAT THE CALLER ADMINISTERS, matching the mutation paths. Holding
    # owner *somewhere* in a workspace is enough to reach this endpoint, but it is
    # not enough to see all of it: an owner of `ws.billing.*` could otherwise
    # enumerate every grant in `ws` -- principals, roles and patterns for
    # collections they have no authority over -- while `_check_pattern_access`
    # correctly refuses to let them CHANGE any of it. Read and write now answer
    # the same question, so the listing shows exactly the grants this caller could
    # act on.
    policies = []
    try:
        coll = db.collection(workspace).document("$policies").collection("access")
        for doc in coll.stream():
            data = doc.to_dict() or {}
            pattern = data.get("pattern", f"{workspace}.*")
            if not _check_pattern_access(db, workspace, identity, pattern):
                continue
            policies.append(
                PolicyInfo(
                    identity=data.get("principal", doc.id),
                    role=data.get("role", "reader"),
                    pattern=pattern,
                    policy=doc.id,
                )
            )
    except Exception as exc:
        logger.error("Failed to list workspace policies: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to read policies from firestore",
        ) from exc

    return WorkspacePoliciesResponse(principals=policies)


@router.get(
    "/workspace/{workspace}/effective-permissions.csv",
    status_code=status.HTTP_200_OK,
    summary="Export effective permissions",
    description=(
        "Export a CSV of who has access to every dataset and view in the workspace, "
        "resolving each policy's pattern against the workspace's actual catalog. A "
        "policy scoped to a wildcard pattern appears on one row per dataset it covers, "
        "so the same policy_id can repeat across many rows. Owner-only: this is a full "
        "map of who can reach every resource in the workspace, not a single grant."
    ),
    responses={
        200: {
            "description": "CSV export of effective permissions.",
            "content": {"text/csv": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
def export_effective_permissions(
    workspace: str = Path(..., description="Workspace name"),
    claims: dict = Depends(require_bearer_token),
) -> Response:
    """Export a CSV of resolved (dataset, principal, role) access for a workspace."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )

    # Only owners -- not admins -- can pull the full access map. See
    # _check_workspace_owner_access.
    if not _check_workspace_owner_access(db, workspace, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="insufficient permissions to export workspace effective permissions",
        )

    try:
        datasets = _list_workspace_datasets(db, workspace)
        policy_docs = list(db.collection(workspace).document("$policies").collection("access").stream())
    except Exception as exc:
        logger.error("Failed to build effective-permissions export: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to read policies from firestore",
        ) from exc

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "workspace",
            "collection",
            "dataset",
            "principal",
            "role",
            "policy_id",
            "pattern",
            "created_at",
            "updated_at",
            "updated_by",
        ]
    )

    row_count = 0
    for collection, dataset in datasets:
        resource = f"{workspace}.{collection}.{dataset}"
        for doc in policy_docs:
            data = doc.to_dict() or {}
            pattern = data.get("pattern")
            # `resource_matches`, not bare fnmatch: this export claims to say who
            # can reach each dataset, so it has to answer with the SAME matcher
            # the engine enforces with. Raw fnmatch is case-sensitive on Linux,
            # so a differently-cased grant would have been honoured at query time
            # and omitted from the very report used to audit it.
            if not pattern or not resource_matches(resource, pattern):
                continue
            writer.writerow(
                [
                    workspace,
                    collection,
                    dataset,
                    data.get("principal", ""),
                    data.get("role", ""),
                    doc.id,
                    pattern,
                    _format_timestamp(data.get("created_at")) or "",
                    _format_timestamp(data.get("updated_at")) or "",
                    data.get("updated_by", ""),
                ]
            )
            row_count += 1

    _audit_effective_permissions_export(actor=identity, workspace=workspace, row_count=row_count)

    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{workspace}-effective-permissions.csv"'},
    )


@router.get(
    "/workspace/{workspace}/policies/{policy_id}",
    response_model=PolicyDetail,
    status_code=status.HTTP_200_OK,
    summary="Get policy details",
    description="Get detailed information about a specific policy.",
)
def get_policy(
    workspace: str = Path(..., description="Workspace name"),
    policy_id: str = Path(..., description="Policy ID"),
    claims: dict = Depends(require_bearer_token),
) -> PolicyDetail:
    """Get details of a specific policy."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    
    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )
    
    # Check if user has access to manage policies for this workspace
    if not _check_workspace_access(db, workspace, identity):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="insufficient permissions to view workspace policies",
        )
    
    # Fetch the policy document from $policies/access
    try:
        policy_doc = (
            db.collection(workspace)
            .document("$policies")
            .collection("access")
            .document(policy_id)
            .get()
        )

        if not policy_doc.exists:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="policy not found",
            )

        data = policy_doc.to_dict() or {}
        pattern = data.get("pattern", f"{workspace}.*")

        # Scoped as the listing above is, and for the same reason. 404 rather than
        # 403: to a caller with no authority over this pattern, a policy they may
        # not read is indistinguishable from one that does not exist -- answering
        # 403 would confirm the grant exists and let the endpoint be walked by id.
        if not _check_pattern_access(db, workspace, identity, pattern):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="policy not found",
            )

        return PolicyDetail(
            principal=Principal(identity=data.get("principal", policy_id)),
            role=data.get("role", "reader"),
            pattern=pattern,
            created_at=_format_timestamp(data.get("created_at")),
            updated_at=_format_timestamp(data.get("updated_at")),
            updated_by=Principal(identity=data.get("updated_by", identity)) if data.get("updated_by") else None,
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Failed to get policy: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to read policy from firestore",
        ) from exc


@router.post(
    "/workspace/{workspace}/policies",
    response_model=CreatePolicyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create policy",
    description="Create a new access policy for a user in the workspace.",
)
def create_policy(
    workspace: str = Path(..., description="Workspace name"),
    request: CreatePolicyRequest = ...,
    claims: dict = Depends(require_bearer_token),
) -> CreatePolicyResponse:
    """Create a new policy for a workspace."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    _check_age_gate(claims)

    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )

    # Nobody can grant themselves access, regardless of what authority they
    # otherwise hold -- self-service grants aren't auditable the same way a
    # second party approving them is. Ask another owner/admin to do it instead.
    if request.principal.identity == identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="you cannot grant yourself access; ask another owner or admin to do it",
        )

    # Check if user has owner/admin authority over the specific pattern being granted
    # (not just anywhere in the workspace) — see _check_pattern_access.
    if not _check_pattern_access(db, workspace, identity, request.pattern):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="insufficient permissions to create a policy for this pattern",
        )

    # Validate role
    valid_roles = ROLES
    if request.role not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"invalid role, must be one of: {', '.join(valid_roles)}",
        )

    # Reject policies for a principal or resource that doesn't exist, and for a
    # principal that exists but is currently blocked from receiving new access.
    # The wildcard principal isn't a real, lookup-able user, so it's exempt from
    # both checks.
    try:
        if request.principal.identity != WILDCARD_PRINCIPAL:
            user_record = _lookup_user_record(request.principal.identity)
            if user_record is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="no user with that name was found",
                )

            # authenticate.opteryx itself only treats "active" as usable (see its
            # create_access_token, which refuses to issue a token for any other
            # status) -- every other status (suspended/not-activated/soft-deleted/
            # reserved/etc.) means the account is currently blocked.
            user_status = user_record.get("status", "active")
            if user_status != "active":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="user is currently blocked from receiving new access",
                )

        if _workspace_is_bound(db, _pattern_segments(request.pattern)[0]):
            # Bound workspace: the courtesy existence check has nothing local
            # to check against and is deliberately skipped (see
            # _workspace_is_bound). The grant is still pattern-validated and
            # authority-checked above; only the does-the-target-exist
            # nicety is waived.
            logger.info(
                f"grant existence pre-check skipped: workspace "
                f"{_pattern_segments(request.pattern)[0]!r} is bound to an external catalog"
            )
        elif not _resource_exists(db, request.pattern):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"pattern {request.pattern!r} does not reference an existing workspace, collection, or dataset",
            )

        # Deconfliction: don't let a new grant duplicate or become redundant
        # alongside a policy the principal already holds. See _find_policy_conflict.
        conflict = _find_policy_conflict(
            db, workspace, request.principal.identity, request.pattern, request.role
        )
        if conflict:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=conflict)
    except HTTPException:
        raise
    except Exception as exc:
        # Log the real cause server-side only -- the client-facing detail must not
        # name our backing store or other internals.
        logger.error("Failed to validate principal/pattern existence: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to validate policy request",
        ) from exc

    # Create the policy document
    try:
        now = datetime.datetime.now(datetime.timezone.utc)
        policy_data = {
            "principal": request.principal.identity,
            "role": request.role,
            "pattern": request.pattern,
            "created_at": now,
            "updated_at": now,
            "updated_by": identity,
        }

        # create a new random-id document under $policies/access
        import uuid

        doc_id = uuid.uuid4().hex
        policy_ref = (
            db.collection(workspace)
            .document("$policies")
            .collection("access")
            .document(doc_id)
        )

        policy_ref.set(policy_data)

        _audit_policy_change(
            "policy.created",
            actor=identity,
            workspace=workspace,
            policy_id=doc_id,
            principal=request.principal.identity,
            role=request.role,
            pattern=request.pattern,
        )

        return CreatePolicyResponse(
            policy=doc_id,
            message="policy created successfully",
        )
    except Exception as exc:
        logger.error("Failed to create policy: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to create policy in firestore",
        ) from exc


@router.post(
    "/workspace/{workspace}/genesis",
    response_model=GenesisGrantResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Bootstrap a new workspace's initial policies",
    description=(
        "Create the initial set of access policies for a brand-new workspace, one "
        "policy per {identity, role} pair, each scoped to the whole workspace "
        "(pattern `{workspace}.*`). This is a trusted bootstrap operation for "
        "whatever creates the workspace record in the first place (e.g. "
        "billing.opteryx's workspace-create endpoint) to hand it an explicit "
        "member list at creation time, rather than every caller becoming sole "
        "owner. Refuses with 409 if the workspace already has any policy at all -- "
        "this can only be used once, to bootstrap a workspace that doesn't have "
        "policies yet, not to add owners to one that already does."
    ),
)
def create_genesis_policies(
    workspace: str = Path(..., description="Workspace name"),
    request: GenesisGrantRequest = ...,
    claims: dict = Depends(require_bearer_token),
) -> GenesisGrantResponse:
    """Bootstrap a brand-new workspace with an explicit set of owner/role grants."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    # `claims` is the *original caller's*, never a service credential. The
    # workspace-create route calls this function in-process and hands its own
    # `claims` straight through (see `_bootstrap_genesis_policies`); before
    # billing.opteryx and policy.opteryx merged, it forwarded that caller's raw
    # JWT over HTTP for the same reason. Either way `claims` carries the
    # caller's own `billing_eligible_at`, exactly like create/update/delete
    # below. Workspace
    # creation is itself a mutation gated by billing-account membership, so a
    # caller who hasn't cleared the age gate must not be able to bootstrap a
    # workspace's initial owner grants either.
    _check_age_gate(claims)

    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )

    pattern = f"{workspace}.*"
    try:
        validate_pattern_does_not_target_reserved_resource(pattern)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # Validate every role up front, before writing anything -- a bad role partway
    # through the list must not leave a partially-bootstrapped workspace behind.
    valid_roles = ROLES
    for grant in request.grants:
        if grant.role not in valid_roles:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid role {grant.role!r} for {grant.identity!r}, must be one of: {', '.join(valid_roles)}",
            )
        try:
            validate_wildcard_rule(grant.identity, pattern)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


    access_coll = db.collection(workspace).document("$policies").collection("access")

    # Guard against this being called on a workspace that already has policies --
    # genesis is only for bootstrapping a workspace that doesn't exist yet from
    # this service's point of view. Without this check, calling it twice (or
    # against an existing, already-owned workspace) would let anyone holding a
    # valid bearer token mint themselves a fresh owner grant with none of the
    # self-grant/pattern-authority checks below, which only make sense because a
    # genuinely new workspace has no existing owner to protect.
    try:
        existing_policy = next(access_coll.stream(), None)
    except Exception as exc:
        logger.error("Failed to check for existing workspace policies: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to validate genesis request",
        ) from exc
    if existing_policy is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="workspace already has access policies; genesis can only bootstrap a brand-new workspace",
        )

    # Every GRANTEE must exist and be usable, exactly as the ordinary create path
    # requires. Genesis skipped this, so a typo'd, deleted or invented identity
    # could be written in as a workspace OWNER -- a grant nobody can ever
    # authenticate as, and (because a trigger's runs-as is not checked for
    # existence either) a ready-made pin for standing work that resolves to no
    # policies at all. The wildcard is exempt: it names every user, not an account.
    #
    # Deliberately AFTER the 409 above, and before any write: a caller who may
    # not bootstrap this workspace should not be able to use the grantee check as
    # an oracle for which usernames exist, and a bad identity partway through the
    # list must not leave a half-bootstrapped workspace behind.
    for grant in request.grants:
        if grant.identity == WILDCARD_PRINCIPAL:
            continue
        user_record = _lookup_user_record(grant.identity)
        if user_record is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"no user with that name was found: {grant.identity!r}",
            )
        if user_record.get("status", "active") != "active":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"user is currently blocked from receiving new access: {grant.identity!r}",
            )

    # No self-grant check and no _find_policy_conflict call here, unlike
    # create_policy -- both exist to stop a peer who already holds some authority
    # in the workspace from granting themselves more, or from layering a
    # redundant/conflicting grant on top of one that already exists. Neither
    # applies here: the workspace has no policies yet (just confirmed above), so
    # there's no existing owner to protect and nothing for a new grant to
    # conflict with. This route is the trusted, one-time act of creating that
    # first authority, analogous to billing.opteryx making the caller the first
    # billing_admin on a brand-new billing account with no invite/grant flow.
    import uuid

    now = datetime.datetime.now(datetime.timezone.utc)
    created_ids: list[str] = []
    try:
        for grant in request.grants:
            doc_id = uuid.uuid4().hex
            policy_data = {
                "principal": grant.identity,
                "role": grant.role,
                "pattern": pattern,
                "created_at": now,
                "updated_at": now,
                "updated_by": identity,
            }
            access_coll.document(doc_id).set(policy_data)
            created_ids.append(doc_id)

            _audit_policy_change(
                "policy.created",
                actor=identity,
                workspace=workspace,
                policy_id=doc_id,
                principal=grant.identity,
                role=grant.role,
                pattern=pattern,
            )
    except Exception as exc:
        logger.error("Failed to create genesis policies: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to create genesis policies in firestore",
        ) from exc

    return GenesisGrantResponse(
        policies=created_ids,
        message="genesis policies created successfully",
    )


@router.put(
    "/workspace/{workspace}/policies/{policy_id}",
    status_code=status.HTTP_200_OK,
    summary="Update policy",
    description="Update an existing access policy.",
)
def update_policy(
    workspace: str = Path(..., description="Workspace name"),
    policy_id: str = Path(..., description="Policy ID"),
    request: UpdatePolicyRequest = ...,
    claims: dict = Depends(require_bearer_token),
) -> dict:
    """Update an existing policy."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    _check_age_gate(claims)

    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )
    
    # Validate role
    valid_roles = ROLES
    if request.role not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"invalid role, must be one of: {', '.join(valid_roles)}",
        )

    # Update the policy document
    try:
        policy_ref = (
            db.collection(workspace)
            .document("$policies")
            .collection("access")
            .document(policy_id)
        )

        # Check if policy exists
        existing = policy_ref.get()
        if not existing.exists:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="policy not found",
            )

        existing_data = existing.to_dict() or {}

        # Nobody can modify their own access -- see the matching check in
        # create_policy. Otherwise self-modifying this policy's role would be an
        # end-run around that rule.
        if existing_data.get("principal") == identity:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="you cannot modify your own access; ask another owner or admin to do it",
            )

        # Require owner/admin authority over both the policy's current pattern and the
        # requested new pattern — otherwise a grantor could edit a policy scoped to a
        # pattern they don't govern, or use the edit to move it under one they don't
        # govern either. See _check_pattern_access.
        if not _check_pattern_access(
            db, workspace, identity, existing_data.get("pattern", "")
        ) or not _check_pattern_access(db, workspace, identity, request.pattern):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient permissions to update this policy",
            )

        # The request carries no principal, so an update could otherwise widen an
        # existing wildcard-principal policy's pattern to a glob — wildcards in both.
        # Check the new pattern against the principal already stored on the document.
        try:
            validate_wildcard_rule(existing_data.get("principal", ""), request.pattern)
            validate_pattern_does_not_target_reserved_resource(request.pattern)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        now = datetime.datetime.now(datetime.timezone.utc)
        update_data = {
            "role": request.role,
            "pattern": request.pattern,
            "updated_at": now,
            "updated_by": identity,
        }

        policy_ref.update(update_data)

        _audit_policy_change(
            "policy.updated",
            actor=identity,
            workspace=workspace,
            policy_id=policy_id,
            principal=existing_data.get("principal", ""),
            role=request.role,
            pattern=request.pattern,
            previous_role=existing_data.get("role"),
            previous_pattern=existing_data.get("pattern"),
        )

        return {"message": "policy updated successfully"}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Failed to update policy: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to update policy in firestore",
        ) from exc


@router.delete(
    "/workspace/{workspace}/policies/{policy_id}",
    status_code=status.HTTP_200_OK,
    summary="Delete policy",
    description="Remove an access policy from the workspace.",
)
def delete_policy(
    workspace: str = Path(..., description="Workspace name"),
    policy_id: str = Path(..., description="Policy ID"),
    claims: dict = Depends(require_bearer_token),
) -> dict:
    """Delete a policy from a workspace."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    _check_age_gate(claims)

    db = _get_firestore_client(database="catalogs")
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )
    
    # Delete the policy document
    try:
        policy_ref = (
            db.collection(workspace)
            .document("$policies")
            .collection("access")
            .document(policy_id)
        )

        # Check if policy exists
        existing = policy_ref.get()
        if not existing.exists:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="policy not found",
            )

        existing_data = existing.to_dict() or {}

        # Nobody can revoke their own access -- see the matching check in
        # create_policy.
        if existing_data.get("principal") == identity:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="you cannot revoke your own access; ask another owner or admin to do it",
            )

        # Require owner/admin authority over the pattern this policy grants — not just
        # anywhere in the workspace. See _check_pattern_access.
        existing_pattern = existing_data.get("pattern", "")
        if not _check_pattern_access(db, workspace, identity, existing_pattern):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient permissions to delete this policy",
            )

        policy_ref.delete()

        _audit_policy_change(
            "policy.deleted",
            actor=identity,
            workspace=workspace,
            policy_id=policy_id,
            principal=existing_data.get("principal", ""),
            previous_role=existing_data.get("role"),
            previous_pattern=existing_pattern,
        )

        return {"message": "policy deleted successfully"}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Failed to delete policy: %s %s", type(exc), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="failed to delete policy from firestore",
        ) from exc
