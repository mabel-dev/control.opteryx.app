"""Policy models for the service."""

from opteryx_access import InvalidPatternError
from opteryx_access import validate_pattern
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


def validate_pattern_does_not_target_reserved_resource(pattern: str) -> None:
    """Reject a pattern opteryx-access would refuse to issue a policy over.

    A thin adapter, not a rule of this service's own. Which workspaces are
    reserved (`opteryx_access.RESERVED_WORKSPACES`: public, personal, samples
    and demo, each decided by the library's implicit grants and never by a
    policy document), that a workspace segment must be literal (so `*`, `pub*`
    and `d?mo` cannot route around the reservation), and that the synthetic
    per-workspace `information_schema` collection is not grantable on its own
    are all `opteryx_access.validate_pattern`'s to decide. This service kept
    its own copy of that list, and it drifted -- it never learned `samples`,
    and would not have learned `demo` -- so the copy is gone.

    It also brings the library's SHAPE rules with it: a segment must be `*` or
    a name starting with a letter and using only letters, digits and
    underscores. That is the same check `GRANT` applies to every later policy
    on the workspace, so a genesis grant the SQL surface could never have
    written is refused here rather than stored.

    The library raises `InvalidPatternError`, which is not a `ValueError`; it
    is re-raised as one so the routes that turn a `ValueError` into a 400 keep
    doing so.

    Raises:
        ValueError: if opteryx-access refuses the pattern, with its message.
    """
    try:
        validate_pattern(pattern)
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
