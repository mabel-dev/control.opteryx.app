"""Policy models for the service."""

import fnmatch
from typing import Optional

from pydantic import BaseModel
from pydantic import Field
from pydantic import model_validator

# The grantable roles, highest privilege first. Single source of truth: the
# routes validate against this, `_ROLE_RANK` orders by it, and it is published
# in the OpenAPI schema so the docs site can list the values without anyone
# restating them in prose on every field.
# These are DATA roles, and the list must match `opteryx_access.roles.ROLES` --
# the library the engine actually enforces. There is deliberately no `admin`:
# `admin` is a BILLING role, and was never a data role the engine could honour.
# Storing it here made it grantable and token-embeddable while `ACTION_ROLES`
# had no entry for it, so an `admin` grant conferred nothing at the data plane
# -- not even READ -- while control still treated it as owner-equivalent for
# administering policy. One grant, two answers, depending which surface asked.
ROLES = ("owner", "writer", "reader")

# Schema metadata only -- the fields stay `str`, so an invalid role is still
# rejected by the routes with a 400 naming the valid values, rather than by
# FastAPI with a 422 before the route is reached.
_ROLE_SCHEMA = {"enum": list(ROLES)}

_ROLE_DOCS = (
    "See [Security & Permissions](/docs/core-concepts/access-and-permissions) "
    "for what each role can do."
)


class Principal(BaseModel):
    """Represents a principal (user) in a policy."""

    identity: str = Field(..., description="User identity (e.g., username, email, subject)")


class PolicyInfo(BaseModel):
    """Information about a single policy."""

    identity: str = Field(..., description="User identity this policy applies to")
    role: str = Field(..., description=f"Role granted. {_ROLE_DOCS}", json_schema_extra=_ROLE_SCHEMA)
    pattern: str = Field(..., description="Resource pattern (e.g., 'analytics.*', 'analytics.sales.*')")
    policy: str = Field(..., description="Policy document ID")


class WorkspacePoliciesResponse(BaseModel):
    """Response with all policies for a workspace."""

    principals: list[PolicyInfo] = Field(..., description="List of policies")


class PolicyDetail(BaseModel):
    """Detailed information about a specific policy."""

    principal: Principal = Field(..., description="User this policy applies to")
    role: str = Field(..., description=f"Role granted. {_ROLE_DOCS}", json_schema_extra=_ROLE_SCHEMA)
    pattern: str = Field(..., description="Resource pattern")
    created_at: Optional[str] = Field(None, description="When the policy was created (ISO format)")
    updated_at: Optional[str] = Field(None, description="When the policy was last updated (ISO format)")
    updated_by: Optional[Principal] = Field(None, description="Who last updated the policy")


# Principal matching any authenticated user.
WILDCARD_PRINCIPAL = "*"

# Characters that make a pattern match more than one resource.
_GLOB_CHARACTERS = "*?["


def validate_wildcard_rule(principal: str, pattern: str) -> None:
    """Reject policies that are wildcarded in both principal and pattern.

    A policy may say "everyone, on this exact resource" or "this person, on anything
    matching a pattern" — but "everyone, on anything" is a grant nobody would write on
    purpose and which no listing surfaces as unusual. Requiring the wildcard principal
    to name its resource exactly keeps the blast radius of "*" bounded and reviewable.

    Raises:
        ValueError: if both sides are wildcarded, or a wildcard principal has no pattern.
    """
    if principal != WILDCARD_PRINCIPAL:
        return

    if not pattern:
        raise ValueError(
            "a policy for the wildcard principal '*' must specify an exact resource pattern"
        )

    if any(ch in pattern for ch in _GLOB_CHARACTERS):
        raise ValueError(
            f"pattern {pattern!r} is not allowed for the wildcard principal '*': a policy "
            "may use a wildcard principal or a wildcard pattern, not both. Specify a "
            "fully-qualified resource."
        )


# Workspaces that are never grantable through a policy: access to them is decided
# by a mechanism other than the access-policy documents this service manages.
_RESERVED_WORKSPACES = ("public", "personal")

# Synthetic per-workspace collection that odata.opteryx generates on the fly for
# whoever already has access to that workspace (see is_virtual_information_schema
# in odata.opteryx). It has no real catalog entry of its own, so it can't be
# granted as an independent resource.
_INFORMATION_SCHEMA_COLLECTION = "information_schema"


def validate_pattern_does_not_target_reserved_resource(pattern: str) -> None:
    """Reject patterns that grant access to a reserved, non-grantable resource.

    - "public.*": public-workspace access is curated via a hardcoded anonymous
      allowlist (odata.opteryx's ANONYMOUS_EXEMPT_PAIRS), not ad-hoc policies.
    - "personal.*": odata.opteryx hardcodes every personal dataset as owner-only
      regardless of policy documents, so a grant here would be misleading at
      best -- it lets someone believe they've shared access that was never used.
    - "*.information_schema.*": a synthetic per-workspace view, not a real
      catalog entry -- see _INFORMATION_SCHEMA_COLLECTION above.

    A workspace segment that merely *could* match one of these via a wildcard
    (e.g. "*" or "pub*") is rejected too, not just an exact "public"/"personal" --
    otherwise the restriction is trivial to route around.

    Raises:
        ValueError: if the pattern targets a reserved resource.
    """
    parts = pattern.split(".", 2)
    workspace = parts[0] if parts else ""
    collection = parts[1] if len(parts) > 1 else None

    for reserved in _RESERVED_WORKSPACES:
        if workspace and fnmatch.fnmatch(reserved, workspace):
            raise ValueError(
                f"pattern {pattern!r} is not allowed: the {reserved!r} workspace cannot be "
                "granted through a policy"
            )

    if collection == _INFORMATION_SCHEMA_COLLECTION:
        raise ValueError(
            f"pattern {pattern!r} is not allowed: {_INFORMATION_SCHEMA_COLLECTION!r} is a "
            "synthetic per-workspace resource and cannot be granted independently"
        )


class CreatePolicyRequest(BaseModel):
    """Request to create a new policy."""

    principal: Principal = Field(..., description="User to grant access to")
    role: str = Field(..., description=f"Role to grant. {_ROLE_DOCS}", json_schema_extra=_ROLE_SCHEMA)
    pattern: str = Field(..., description="Resource pattern (e.g., 'analytics.*')")

    @model_validator(mode="after")
    def _check_wildcard_rule(self):
        validate_wildcard_rule(self.principal.identity, self.pattern)
        validate_pattern_does_not_target_reserved_resource(self.pattern)
        return self


class UpdatePolicyRequest(BaseModel):
    """Request to update an existing policy.

    Note this carries no `principal`, so the wildcard rule cannot be enforced here —
    an update could otherwise widen the pattern of an existing wildcard-principal
    policy. The route checks it against the stored principal instead.
    """

    role: str = Field(..., description=f"Updated role. {_ROLE_DOCS}", json_schema_extra=_ROLE_SCHEMA)
    pattern: str = Field(..., description="Updated resource pattern")


class CreatePolicyResponse(BaseModel):
    """Response after creating a policy."""

    policy: str = Field(..., description="ID of the created policy")
    message: str = Field(..., description="Success message")


class GenesisGrant(BaseModel):
    """One identity/role pair to grant when bootstrapping a brand-new workspace."""

    identity: str = Field(..., description="User identity to grant access to")
    role: str = Field(..., description=f"Role to grant. {_ROLE_DOCS}", json_schema_extra=_ROLE_SCHEMA)


class GenesisGrantRequest(BaseModel):
    """Request to create the initial set of policies for a brand-new workspace.

    Unlike `CreatePolicyRequest`, there's no single `pattern` on the request --
    every grant is scoped to the whole workspace (`{workspace}.*`) by the route
    itself, since this is about establishing who owns/administers the workspace
    as a whole at creation time, not granting access to one resource within it.
    """

    grants: list[GenesisGrant] = Field(
        ..., min_length=1, description="Identity/role pairs to grant over the whole workspace"
    )


class GenesisGrantResponse(BaseModel):
    """Response after bootstrapping a new workspace's initial policies."""

    policies: list[str] = Field(..., description="IDs of the created policy documents, one per grant")
    message: str = Field(..., description="Success message")


class LocalityPolicyRequest(BaseModel):
    """Represents a locality policy for a workspace."""

    allowed_regions: list[str] = Field(..., description="Allowed regions for the workspace")


class PolicyStoredResponse(BaseModel):
    """Generic response for stored policy documents."""

    message: str = Field(..., description="Result message")
