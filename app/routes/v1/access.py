"""Workspace access-policy bootstrap and the authority helpers around it.

This module exposes NO routes. Policy CRUD -- create, update, revoke, list, and the
effective-permissions export -- used to be an HTTP surface on this service; it
is now SQL, executed through the query engine against the same
`{workspace}/$policies/access` documents this route writes:

    GRANT <role> ON <kind> <object> TO USER <user>
    REVOKE <role> ON <kind> <object> FROM USER <user>
    SHOW GRANTS ON <kind> <object>
    SHOW EFFECTIVE GRANTS ON <kind> <object>

opteryx-core plans those statements and `opteryx_access.capability` applies
them. That is the same library this file already defers to for who may
administer what, so the two surfaces were answering one question twice; the
removed handlers each restated the authority, self-grant, and conflict rules in
their own words.

Genesis has no SQL counterpart and stays: it is the one-time bootstrap that
creates a brand-new workspace's first policies, called in-process by workspace
creation (see `app/routes/v1/workspaces.py`) before any owner exists for a
GRANT to be authorized against.

Genesis is NOT an HTTP route (SEC-06 CTRL-2). The public
`POST /v1/access/workspace/{workspace}/genesis` was a leftover from when
policy.opteryx was its own service. Its only gates were the age gate and "no
policies yet", so any token holder could make themselves owner of any
policy-less namespace, reserved ones included. Workspace creation's
billing-admin and reservation checks run before it calls genesis. Those checks
are the real gate, and an HTTP route skips them.
"""

import datetime
import time
from typing import Optional

from fastapi import HTTPException, status
from google.cloud.firestore_v1.base_query import FieldFilter

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.models.policy import (
    ROLES,
    GenesisGrantRequest,
    GenesisGrantResponse,
    validate_wildcard_rule,
    workspace_policy_pattern,
)

from opteryx_access import RESERVED_WORKSPACES
from opteryx_access.checks import maintenance_identity

logger = get_logger()

# Principal matching any authenticated user (see authorize.opteryx's evaluate.py).
WILDCARD_PRINCIPAL = "*"

# The role `ALTER WORKSPACE ... SET maintenance TO ON` grants the compaction identity
# (opteryx-access `set_workspace_maintenance`). A policy at any other role is not the setting.
MAINTENANCE_ROLE = "writer"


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

    Deliberately weak: it proves only that SOME administrable grant exists in
    the workspace, which is the right question for "may this caller see the
    workspace at all" and the wrong one for "may they change a given policy" --
    that one is `GRANT`/`REVOKE`'s to answer, in the library.
    """
    from opteryx_access import has_workspace_access

    try:
        return has_workspace_access(_workspace_policies(db, workspace), identity)
    except Exception as exc:
        logger.debug("Failed to check workspace access: %s %s", type(exc), exc)
        return False


def _check_pattern_access(db, workspace: str, identity: str, pattern: str) -> bool:
    """Whether `identity` holds an administrable grant covering `pattern`.

    DECIDED BY `opteryx_access.can_administer_pattern` -- see
    `_check_workspace_access` for why the decision does not live here.

    `_check_workspace_access` only proves an administrable grant exists
    *somewhere* in the workspace, which would let someone who owns e.g.
    "billing.*" act on an unrelated pattern like "ops.*" they have no authority
    over. This asks the narrower question: does the caller's own pattern cover
    the one in hand, so authority cannot escalate outside the scope they were
    actually given.

    Its caller is now workspace_catalog's rebind check (`{name}.*` -- rebinding
    redefines where every dataset in the workspace comes from, so it is the
    whole workspace's owner's to do). It used to gate policy mutation too; that
    is `GRANT`/`REVOKE`'s job now, and the library applies this same rule there.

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


# Workspaces whose access is decided OUTSIDE policy documents. Derived from
# `opteryx_access.RESERVED_WORKSPACES`, which is what `validate_pattern`
# refuses to write a policy for: any name in it has an empty `$policies/access`
# BY CONSTRUCTION, so a grant-reading check answers "no" for every caller
# forever. Their real permissions are the hardcoded `implicit_grants`.
#
# `public` is NOT here: since opteryx-access 0.2.24 it holds no implicit grant
# and is an ordinary workspace, decided by its issued policies (`anonymous`
# reader, owner for the platform identities).
IMPLICIT_WORKSPACES = frozenset(RESERVED_WORKSPACES)


def read_capable(policies, name: str, identity: str) -> bool:
    """Whether `identity` can SEE workspace `name`, given its stored policies.

    The weakest of the three questions this module answers, and the right one
    for a READ. `_check_pattern_access(db, ws, id, f"{ws}.*")` asks whether the
    caller administers the WHOLE workspace - the bar for ALTER and for minting
    grants - and `_check_workspace_access` whether they administer any of it.
    Neither is what "may this caller look at this" means, and using one of them
    to gate a read refuses every reader the workspace has.

    DECIDED BY `opteryx_access`: `workspace_roles` is every role the identity
    holds anywhere in the workspace - its implicit grants first, then the
    issued ones handed to it - and `action_allowed_for_role` is which of those
    may READ. The same declarations the engine enforces with, so this service
    holds no list of its own of who implicitly reads what (`samples`
    for every signed-in identity, each identity its own
    `personal.<identity>`). Matching on the workspace segment is what
    makes `personal` work: every identity holds owner on
    `personal.<identity>.*` and never on `personal.*`, so a check for the
    latter is unanswerable by design.

    What stays here is only which stored POLICIES are this identity's: its
    own, plus any wildcard-principal policy, because a human's token carries
    wildcard grants and the tree shows them the workspace, plus an `anonymous`
    policy that covers the WHOLE workspace (`ws.*`; reader only, by the library):
    every signed-in token carries it (authenticate.opteryx), and it is how
    `public` is read. A narrower `anonymous` policy (`ws.coll.*`) publishes that
    data and not the workspace around it, so it does not count here. An issued grant
    qualifies wherever in the workspace it points: a reader granted
    `ws.coll.*` sees `ws`.

    No issued policy is consulted for an `IMPLICIT_WORKSPACES` name, matching
    `can_perform_action`'s rule that a reserved workspace is decided by
    implicit grants alone: `workspace_roles` does not apply that cap itself,
    and a policy over one could only be one written before the name was
    reserved, or straight into the store.

    Takes policies rather than reading them, so a caller testing N principals
    against one workspace pays for one read.
    """
    from opteryx_access import ANONYMOUS_PRINCIPAL
    from opteryx_access import action_allowed_for_role
    from opteryx_access import workspace_roles
    from opteryx_access.patterns import normalize

    issued = []
    if identity and name not in IMPLICIT_WORKSPACES:
        me = normalize(identity)
        issued = [
            policy.as_grant()
            for policy in policies
            if normalize(policy.principal) in (me, WILDCARD_PRINCIPAL)
            or (
                normalize(policy.principal) == ANONYMOUS_PRINCIPAL
                and normalize(policy.pattern) == f"{normalize(name)}.*"
            )
        ]

    return any(
        action_allowed_for_role(role, "READ")
        for role in workspace_roles(name, identity, issued)
    )


def policies_for(db, name: str):
    """A workspace's stored policies, or [] if they cannot be read. Failing
    closed here is what makes every caller fail closed.

    Skips only the truly reserved workspaces, which can hold no policy.
    `public` is not one of them: its issued policies decide who may read it
    and who may open its published fieldnotes."""
    if name in RESERVED_WORKSPACES:
        return []
    try:
        return _workspace_policies(db, name)
    except Exception as exc:
        logger.debug(f"Failed to read grants for {name!r}: {exc}")
        return []


def can_read_workspace(db, name: str, identity: str) -> bool:
    """Whether `identity` can see `name` at all."""
    return read_capable(policies_for(db, name), name, identity)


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
    # `CLIENTS_FIRESTORE_DATABASE` (default `"(default)"`, today's database)
    # is where authenticate.opteryx's `clients` root - and this collection's
    # legacy `auth_clients`/`identities` fallbacks - actually live. Reading it
    # here rather than hard-coding "(default)" means a future move of that
    # collection to its own database is a config flip, not a code change.
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))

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


def create_genesis_policies(
    *,
    workspace: str,
    request: GenesisGrantRequest,
    claims: dict,
    age_gate_exempt: bool = False,
    maintenance: bool = False,
) -> GenesisGrantResponse:
    """Bootstrap a brand-new workspace with an explicit set of owner/role grants.

    One policy per {identity, role} pair, each over the whole workspace
    (`{workspace}.*`). Refuses with 409 if the workspace already has any policy.

    `maintenance` also turns automatic maintenance on. The setting IS a policy:
    the platform's compaction identity holding `writer` over the workspace, the
    one `ALTER WORKSPACE ... SET maintenance TO ON|OFF` writes and removes.

    In-process only, and only `_bootstrap_genesis_policies` in workspaces.py may
    call it: that route's billing-admin and reserved-name checks are this
    function's real authorization (see the module docstring).
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    # `claims` is the *original caller's*, never a service credential. The
    # workspace-create route calls this function in-process and hands its own
    # `claims` straight through (see `_bootstrap_genesis_policies`); before
    # billing.opteryx and policy.opteryx merged, it forwarded that caller's raw
    # JWT over HTTP for the same reason. Either way `claims` carries the
    # caller's own `billing_eligible_at`. Workspace
    # creation is itself a mutation gated by billing-account membership, so a
    # caller who hasn't cleared the age gate must not be able to bootstrap a
    # workspace's initial owner grants either.
    #
    # `age_gate_exempt` is the one exception, and only `create_workspace` sets
    # it: a template create (Optyk's sign-up) that met every condition in
    # `_age_gate_exemption`. That route checked those conditions against the
    # same claims before writing anything; skipping here is its decision, not
    # this function's.
    if not age_gate_exempt:
        _check_age_gate(claims)

    db = _get_firestore_client(database=get_config("FIRESTORE_DATABASE", "catalogs"))
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )

    try:
        pattern = workspace_policy_pattern(workspace)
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

    # No self-grant check and no conflict deconfliction here, unlike `GRANT` --
    # both exist to stop a peer who already holds some authority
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
    # The platform's identity is added here, past the grantee checks above: it is
    # not something a caller asked for, and has no user record to look up.
    policies = [(grant.identity, grant.role) for grant in request.grants]
    if maintenance:
        policies.append((maintenance_identity(), MAINTENANCE_ROLE))
    try:
        # One batch: a retry takes any existing policy to mean genesis finished,
        # so a part-written set would never be completed.
        batch = db.batch()
        for principal, role in policies:
            doc_id = uuid.uuid4().hex
            policy_data = {
                "principal": principal,
                "role": role,
                "pattern": pattern,
                "created_at": now,
                "updated_at": now,
                "updated_by": identity,
            }
            batch.set(access_coll.document(doc_id), policy_data)
            created_ids.append(doc_id)
        batch.commit()

        for doc_id, (principal, role) in zip(created_ids, policies):
            _audit_policy_change(
                "policy.created",
                actor=identity,
                workspace=workspace,
                policy_id=doc_id,
                principal=principal,
                role=role,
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
