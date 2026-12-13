"""Re-verification of verified domain claims - docs/design/domain-locking.md §5.

A claim is proven once, at verify. This is what keeps it proven: a scheduled
run re-reads each enforcing claim's TXT record and moves the claim between
`verified`, `at_risk` and `revoked`:

| Observation              | Transition                                           |
|--------------------------|------------------------------------------------------|
| record present           | `last_checked_at` = now, `check_failures` = 0;       |
|                          | an `at_risk` claim is `verified` again               |
|                          | (`domain.recovered`)                                 |
| DNS lookup failed        | `check_failures` += 1 and nothing else. Our          |
|                          | resolver failing is not the customer's record going  |
|                          | missing, so it never starts, advances or ends a      |
|                          | grace period                                         |
| resolved, record absent  | `verified` -> `at_risk`, `at_risk_since` = now       |
|                          | (`domain.at_risk`)                                   |
| absent, grace run out    | `at_risk` -> `revoked`, `verified` -> False, the     |
|                          | registry document deleted (`domain.enforcement_      |
|                          | disabled`)                                           |

An `at_risk` claim keeps its lock and its registry document: only auto-join is
suspended (§5 argues why the two switches part company here): the lock reads
the registry, and auto-join requires `status == "verified"`.

**Expiry needs evidence.** The grace period ends on a run that resolved the
name and found the record still absent - never on elapsed time alone, and
never on a run that could not resolve. Fourteen days of our own DNS outage must
not lift a customer's lock.

**Notifications are derived, not fired.** Each run works out from a claim's
state which of the three notices - `detected`, `halfway`, `expired` - are due,
sends those not yet recorded in `at_risk_notices`, and records them after they
are sent. A notification id is fixed per stage and per at-risk episode, so a
run that crashes between sending and recording sends nothing new next time.
Three bells per episode, never one and never six.

**Reconciliation.** The same pass compares claims with `verified_domains`: an
enforcing claim with no registry document naming its account, and a registry
document with no enforcing claim behind it, are logged as errors and counted.
Neither is repaired here - both are a human's decision, and the backfill
script reports the same cases.

Each transition is written in a transaction that re-reads the claim and its
registry document, and does nothing if the claim has moved since the run looked
at it - released, re-verified or changed by another run. A run that overlaps
another costs a skipped claim, not a wrong one.
"""

from __future__ import annotations

import hmac
import time
from typing import Callable
from typing import Optional

from google.cloud import firestore
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

from app import notifications
from app.billing_accounts import billing_admin_identities
from app.idp_policy import DOMAINS_SUBCOLLECTION
from app.routes.v1 import domains as domains_routes

logger = get_logger()

# Recorded as `revoked_by` and as the audit `actor` for transitions this job
# makes. Not an identity anyone can sign in as.
ACTOR = "system:domain-reverification"

DEFAULT_GRACE_DAYS = 14
# Less than a day on purpose: "at most daily" is the scheduler's cadence, and a
# daily trigger that fires a few minutes early must not find every claim
# checked 23h59m ago and skip a whole day.
DEFAULT_INTERVAL_HOURS = 20
DEFAULT_MAX_CHECKS = 100

NOTICE_DETECTED = "detected"
NOTICE_HALFWAY = "halfway"
NOTICE_EXPIRED = "expired"

# Where a domain notice sends its reader. The domains page does not exist yet
# (DOM-12); account settings is where it will live.
# Where an admin acts on the notice: the Domains section is on the Billing page.
# No #fragment - the web app's bell appends its flags as a query string.
DOMAINS_PAGE = {"url": "/studio/billing.html"}

_DAY = 24 * 60 * 60
_HOUR = 60 * 60


def _positive_number(key: str, default: float) -> float:
    """A positive number from config, or `default`, saying so if it had to.

    A grace period of zero or less would revoke every at-risk claim on its first
    confirmed-absent run - a config typo must not be able to do that.
    """
    raw = get_config(key, None)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except TypeError, ValueError:
        value = 0
    if value <= 0:
        logger.error(f"domain_reverification.bad_config - {key}={raw!r}; using {default}")
        return default
    return value


def grace_seconds() -> int:
    return int(_positive_number("DOMAIN_REVERIFY_GRACE_DAYS", DEFAULT_GRACE_DAYS) * _DAY)


def interval_seconds() -> int:
    return int(_positive_number("DOMAIN_REVERIFY_INTERVAL_HOURS", DEFAULT_INTERVAL_HOURS) * _HOUR)


def max_checks() -> int:
    return int(_positive_number("DOMAIN_REVERIFY_MAX_CHECKS", DEFAULT_MAX_CHECKS))


# ---------------------------------------------------------------------------
# Observing
# ---------------------------------------------------------------------------

PRESENT = "present"
ABSENT = "absent"
DNS_FAILED = "dns_failed"


def observe(account_id: str, domain: str, lookup: Callable[[str], list]) -> str:
    """What DNS says about this account's record for `domain`, right now.

    The same record verify asked for, compared the same way, so a claim cannot
    pass re-verification with a record that would not have verified it.
    """
    expected = domains_routes._verification_token(account_id, domain)
    try:
        records = lookup(domain)
    except Exception as exc:  # noqa: BLE001 - any resolver failure is DNS_FAILED, by design
        logger.warning(f"domain_reverification.dns_failed - {domain}: {exc}")
        return DNS_FAILED
    if any(hmac.compare_digest(record, expected) for record in records):
        return PRESENT
    return ABSENT


def is_due(data: dict, now: int, interval: int) -> bool:
    last = data.get("last_checked_at")
    return not isinstance(last, (int, float)) or now - last >= interval


# ---------------------------------------------------------------------------
# Transitions
# ---------------------------------------------------------------------------


def plan_transition(
    data: dict, observation: str, now: int, grace: int
) -> tuple[dict, Optional[str]]:
    """`(updates, audit_event)` for a claim in `data` given what DNS said.

    Pure, so every row of the module docstring's table is a unit test.
    `audit_event` is None when nothing worth auditing happened.
    """
    status = domains_routes.claim_status(data)
    if observation == DNS_FAILED:
        return {"check_failures": int(data.get("check_failures") or 0) + 1}, None

    if observation == PRESENT:
        updates = {"last_checked_at": now, "check_failures": 0}
        if status == "at_risk":
            updates.update({"status": "verified", "at_risk_since": None, "at_risk_notices": []})
            return updates, "domain.recovered"
        return updates, None

    # ABSENT
    if status == "verified":
        return (
            {
                "status": "at_risk",
                "at_risk_since": now,
                "at_risk_notices": [],
                "last_checked_at": now,
                "check_failures": 0,
            },
            "domain.at_risk",
        )
    since = data.get("at_risk_since")
    if not isinstance(since, (int, float)):
        # At risk with no start recorded: start the clock now rather than
        # treat an unknown start as long ago and revoke on the spot.
        return {"at_risk_since": now, "last_checked_at": now, "check_failures": 0}, None
    if now - since >= grace:
        return (
            {
                "status": "revoked",
                "verified": False,
                "revoked_at": now,
                "revoked_by": ACTOR,
                "last_checked_at": now,
                "check_failures": 0,
            },
            "domain.enforcement_disabled",
        )
    return {"last_checked_at": now, "check_failures": 0}, None


@firestore.transactional
def _apply(
    transaction, db, account_id: str, domain: str, expected_status: str, updates: dict
) -> bool:
    """Write `updates` to the claim if it is still in `expected_status`.

    On revocation, also delete the registry document - if, and only if, it
    names this account. False, writing nothing, if the claim moved.
    """
    claim_ref = domains_routes._domains_collection(db, account_id).document(domain)
    registry_ref = domains_routes._registry_ref(db, domain)
    claim = claim_ref.get(transaction=transaction)
    held = registry_ref.get(transaction=transaction)
    if not claim.exists or domains_routes.claim_status(claim.to_dict() or {}) != expected_status:
        return False
    transaction.update(claim_ref, updates)
    if (
        updates.get("status") == "revoked"
        and held.exists
        and (held.to_dict() or {}).get("account_id") == account_id
    ):
        transaction.delete(registry_ref)
    return True


# ---------------------------------------------------------------------------
# Notices
# ---------------------------------------------------------------------------


def notices_due(data: dict, now: int, grace: int) -> list[str]:
    """Which of the three notices this claim's state calls for and has not had.

    `expired` only for a claim this job revoked - an admin's own release or a
    revocation by anything else is not an expiry anyone needs telling about.
    """
    sent = set(data.get("at_risk_notices") or [])
    since = data.get("at_risk_since")
    status = domains_routes.claim_status(data)
    due = []
    if status == "at_risk" and isinstance(since, (int, float)):
        due.append(NOTICE_DETECTED)
        if now - since >= grace / 2:
            due.append(NOTICE_HALFWAY)
    elif (
        status == "revoked" and data.get("revoked_by") == ACTOR and isinstance(since, (int, float))
    ):
        # Only the outcome. If an earlier notice never went out, it is moot now.
        due.append(NOTICE_EXPIRED)
    return [stage for stage in due if stage not in sent]


def _notice_text(stage: str, domain: str, grace_days: int, auto_join: bool) -> tuple[str, str]:
    """Title and body for one notice.

    Says only what is true of this claim: auto-join is mentioned as paused only
    if the claim had it on.
    """
    record = f"{domains_routes.TXT_RECORD_PREFIX}.{domain}"
    if stage == NOTICE_DETECTED:
        paused = (
            f" New sign-ups in {domain} are no longer joined to this account automatically."
            if auto_join
            else ""
        )
        body = (
            f"The TXT record at {record} is no longer there.{paused} The domain "
            f"stays locked to this account for {grace_days} days; republish the "
            "record to keep it."
        )
        return f"{domain}: the verification record has disappeared", body
    if stage == NOTICE_HALFWAY:
        body = (
            f"The TXT record at {record} is still missing. If it is not "
            "republished before the grace period ends, the domain stops being "
            "locked to this account and anyone who can prove they own it may "
            "claim it."
        )
        return f"{domain}: half the grace period has gone", body
    body = (
        f"The TXT record at {record} was missing for the whole grace period, "
        "so the claim has lapsed. Members are where they were. To lock the "
        "domain again, publish the record and verify it."
    )
    return f"{domain} is no longer locked to this account", body


def send_notices(
    db, account_id: str, domain: str, data: dict, stages: list[str], grace: int
) -> list[str]:
    """Bell every billing admin for each stage. Returns the stages fully sent.

    A stage counts as sent only if every admin's bell was written; the next
    run retries the rest, and the fixed id makes the ones already written
    no-ops.
    """
    since = data.get("at_risk_since")
    grace_days = max(1, round(grace / _DAY))
    admins = billing_admin_identities(db, account_id)
    sent = []
    for stage in stages:
        title, body = _notice_text(stage, domain, grace_days, bool(data.get("auto_join")))
        ok = True
        for identity in admins:
            try:
                notifications.create(
                    identity,
                    notification_id=f"domain-{stage}-{account_id}-{domain}-{since}",
                    kind=f"domain.{stage}",
                    title=title,
                    body=body,
                    target=DOMAINS_PAGE,
                    severity="action",
                )
            except Exception as exc:  # noqa: BLE001 - one failed bell must not stop the run
                ok = False
                logger.error(
                    f"domain_reverification.notice_failed - {stage} {domain} to {identity}: {exc}"
                )
        if ok:
            sent.append(stage)
    return sent


def _record_notices(db, account_id: str, domain: str, data: dict, stages: list[str]) -> None:
    """Add `stages` to the claim's `at_risk_notices`.

    A plain read-modify-write of a list of at most three names, which only this
    job writes. If two runs overlap, the loser's write drops a stage the other
    recorded; the next run finds it missing, re-sends it under the same id - a
    no-op - and records it again.
    """
    recorded = list(data.get("at_risk_notices") or [])
    for stage in stages:
        if stage not in recorded:
            recorded.append(stage)
    domains_routes._domains_collection(db, account_id).document(domain).update(
        {"at_risk_notices": recorded}
    )


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------


def _audit(event: str, account_id: str, domain: str, now: int, **extra) -> None:
    logger.audit(
        {
            "event": event,
            "actor": ACTOR,
            "account_id": account_id,
            "domain": domain,
            "timestamp": now,
            **extra,
        }
    )


def run(db, now: Optional[int] = None, lookup: Optional[Callable[[str], list]] = None) -> dict:
    """One pass over every claim. Returns counts of what it saw and did."""
    now = int(time.time()) if now is None else now
    lookup = lookup or domains_routes._lookup_txt_records
    grace, interval, limit = grace_seconds(), interval_seconds(), max_checks()

    summary = {
        "checked": 0,
        "present": 0,
        "dns_failed": 0,
        "absent": 0,
        "at_risk": 0,
        "recovered": 0,
        "disabled": 0,
        "skipped": 0,
        "remaining": 0,
        "notices_sent": 0,
        "divergences": 0,
    }

    registry = {
        snap.id: (snap.to_dict() or {}).get("account_id")
        for snap in db.collection(domains_routes.VERIFIED_DOMAINS_COLLECTION).stream()
    }
    claims = []
    enforcing_by_domain: dict[str, set] = {}
    for snap in db.collection_group(DOMAINS_SUBCOLLECTION).stream():
        parent = snap.reference.parent.parent
        if parent is None:
            continue
        data = snap.to_dict() or {}
        claims.append((parent.id, snap.id, data))
        if domains_routes.claim_status(data) in domains_routes.ENFORCING_STATUSES:
            enforcing_by_domain.setdefault(snap.id, set()).add(parent.id)

    # Reconciliation: report, never repair.
    for domain, accounts in enforcing_by_domain.items():
        for account_id in accounts:
            if registry.get(domain) != account_id:
                summary["divergences"] += 1
                logger.error(
                    f"domain_reverification.divergence - {account_id}/{domain} enforces but "
                    f"the registry names {registry.get(domain)!r}"
                )
    for domain, holder in registry.items():
        if holder not in enforcing_by_domain.get(domain, set()):
            summary["divergences"] += 1
            logger.error(
                f"domain_reverification.divergence - registry gives {domain} to {holder!r} "
                "with no enforcing claim behind it"
            )

    # Checks: enforcing and due, longest-unchecked first, at most `limit`.
    due = [
        (account_id, domain, data)
        for account_id, domain, data in claims
        if domains_routes.claim_status(data) in domains_routes.ENFORCING_STATUSES
        and is_due(data, now, interval)
    ]
    due.sort(key=lambda c: c[2].get("last_checked_at") or 0)
    summary["remaining"] = max(0, len(due) - limit)

    after: dict[tuple[str, str], dict] = {
        (account_id, domain): data for account_id, domain, data in claims
    }
    for account_id, domain, data in due[:limit]:
        summary["checked"] += 1
        observation = observe(account_id, domain, lookup)
        summary[observation] += 1
        updates, event = plan_transition(data, observation, now, grace)
        status = domains_routes.claim_status(data)
        try:
            applied = _apply(db.transaction(), db, account_id, domain, status, updates)
        except Exception as exc:  # noqa: BLE001 - one claim must not stop the run
            logger.error(f"domain_reverification.apply_failed - {account_id}/{domain}: {exc}")
            applied = False
        if not applied:
            summary["skipped"] += 1
            # Moved since the run looked; no notices from a state we did not write.
            after.pop((account_id, domain), None)
            continue
        after[(account_id, domain)] = {**data, **updates}
        if event:
            _audit(event, account_id, domain, now)
            summary[
                {
                    "domain.at_risk": "at_risk",
                    "domain.recovered": "recovered",
                    "domain.enforcement_disabled": "disabled",
                }[event]
            ] += 1

    # Notices, from the state as it now stands - including claims not checked
    # this run, so a notice that failed last time, or a halfway point reached
    # between checks, is still sent.
    for (account_id, domain), data in after.items():
        stages = notices_due(data, now, grace)
        if not stages:
            continue
        sent = send_notices(db, account_id, domain, data, stages, grace)
        if sent:
            try:
                _record_notices(db, account_id, domain, data, sent)
            except Exception as exc:  # noqa: BLE001
                # The bells are out; their ids make the resend next run a no-op.
                logger.error(
                    f"domain_reverification.notice_record_failed - {account_id}/{domain}: {exc}"
                )
            summary["notices_sent"] += len(sent)

    logger.info(f"domain_reverification.run - {summary}")
    return summary
