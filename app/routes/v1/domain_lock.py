"""The domain lock, as the membership routes apply it (DOM-7).

docs/design/domain-locking.md §6.5. `app/domain_claims.check_assignment` makes
the decision; this module is the thin route-side half that every membership
write calls, so the call sites cannot drift apart on which emails count, what
is audited, or which status a denial gets:

- the identity's recorded emails, plus any the call site knows (an invite's
  address, the caller's token) - all of them, §8.5;
- `audit_assignment` for every denial and override;
- `CLAIM_UNAVAILABLE` -> 504, consistent with the domain routes' own lookups;
  every other denial -> 409 with `denial_body`, which never names the holder.

The call sites (§6.5's table; `tests/test_authorization_invariants.py` checks
the list structurally):

| Route | File |
|---|---|
| `create_account` | `app/routes/v1/accounts.py` |
| `invite_member` | `app/routes/v1/members.py` |
| `accept_invite` | `app/routes/v1/members.py` |
| `create_workspace` (genesis grantees) | `app/routes/v1/workspaces.py` |

Service-account creation deliberately does not call this: a service account has
no email and is not a person.
"""

from __future__ import annotations

from typing import Iterable
from typing import Optional

from fastapi import HTTPException
from fastapi import status
from opteryx_shared_services.logging import get_logger

from app import domain_claims
from app.domain_claims import AssignmentDecision
from app.domain_claims import DomainDenialReason

logger = get_logger()


def token_email(claims: Optional[dict]) -> list[str]:
    """The caller's token email, if it has one not marked unverified."""
    if not claims or claims.get("email_verified") is False:
        return []
    email = claims.get("email")
    return [email] if isinstance(email, str) and email else []


def require_assignment_allowed(
    db,
    *,
    identity: str,
    target_account_id: str,
    actor: str,
    extra_emails: Iterable[str] = (),
    existing_member: Optional[dict] = None,
    about_someone_else: bool = False,
) -> AssignmentDecision:
    """Raise unless `identity` may hold membership of `target_account_id`.

    Returns the (allowed) decision so a call site can see its basis. Every
    failure to read - the identity's emails or the claims - is a 504, never an
    allow.
    """
    try:
        emails = domain_claims.identity_emails(db, identity)
    except Exception as exc:  # noqa: BLE001 - unreadable emails are a denial, never a pass
        logger.error(f"domain_lock: emails unreadable for {identity}: {exc}")
        decision = AssignmentDecision(allowed=False, reason=DomainDenialReason.CLAIM_UNAVAILABLE)
    else:
        for email in extra_emails:
            if email and email not in emails:
                emails.append(email)
        decision = domain_claims.check_assignment(
            db, emails, target_account_id, existing_member=existing_member
        )

    domain_claims.audit_assignment(
        decision, actor=actor, identity=identity, target_account_id=target_account_id
    )
    if decision.allowed:
        return decision
    body = domain_claims.denial_body(decision, about_someone_else=about_someone_else)
    if decision.reason == DomainDenialReason.CLAIM_UNAVAILABLE:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=body)
    raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=body)
