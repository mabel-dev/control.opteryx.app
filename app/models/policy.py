"""Policy models for the service."""

from opteryx_access import InvalidPatternError
from opteryx_access import validate_workspace_pattern
from pydantic import BaseModel
from pydantic import Field

# The grantable roles, highest privilege first. Single source of truth: the
# genesis route validates against this, and it is published in the OpenAPI
# schema so the docs site can list the values without anyone restating them in
# prose on every field.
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


def workspace_policy_pattern(workspace: str) -> str:
    """The whole-workspace policy pattern `{workspace}.*`, or a refusal.

    A thin adapter, not a rule of this service's own: every rule is
    `opteryx_access.validate_workspace_pattern`'s. The workspace must be ONE
    literal name exactly as given (a lowercase letter, then lowercase letters,
    digits and underscores), not reserved (`opteryx_access.RESERVED_WORKSPACES`),
    and the pattern must not reach outside it.

    Exactly as given, because the name is also the Firestore key the policies
    are filed under. `victim.*` or `Victim` would be filed under a key of its
    own while the pattern covers every resource in `victim`, and authenticate
    mints a policy from its pattern, not its key: that was a cross-tenant owner
    grant (SEC-06 / OPTERYX-ACCESS-1). Such a name is refused, never cleaned up.

    The library raises `InvalidPatternError`, which is not a `ValueError`; it
    is re-raised as one so the routes that turn a `ValueError` into a 400 keep
    doing so.

    Raises:
        ValueError: if opteryx-access refuses the workspace, with its message.
    """
    try:
        return validate_workspace_pattern(workspace, f"{workspace}.*")
    except InvalidPatternError as exc:
        raise ValueError(str(exc)) from exc


class GenesisGrant(BaseModel):
    """One identity/role pair to grant when bootstrapping a brand-new workspace."""

    identity: str = Field(..., description="User identity to grant access to")
    role: str = Field(..., description=f"Role to grant. {_ROLE_DOCS}", json_schema_extra=_ROLE_SCHEMA)


class GenesisGrantRequest(BaseModel):
    """Request to create the initial set of policies for a brand-new workspace.

    There is no single `pattern` on the request --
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
