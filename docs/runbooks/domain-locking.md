# Runbook: managed email domains (domain locking)

For whoever supports customers who manage their email domain on Opteryx. What
the feature is and why it is built this way: [the design](../design/domain-locking.md).
What customers are told: docs.opteryx.app, *Managed email domains*, *Managing
your email domain* and *Joining your organisation*.

Accounts live in the **`clients`** Firestore database in `mabeldev`. Name it
explicitly in anything you run locally: the `(default)` database holds a stale
copy.

## Where things are

| What | Where |
| --- | --- |
| A claim | `clients` › `billing_accounts/{account_id}/domains/{domain}` |
| Who holds a domain | `clients` › `verified_domains/{domain}` → `{account_id}`. Exists exactly while some claim is `verified` or `at_risk`; **this is what makes a domain locked.** |
| Grandfathered person | `domain_exempt: true` on their member row in the other account |
| Daily re-check | Cloud Scheduler `domain-reverification` (us-east1, `30 4 * * *` UTC) → xb500 `GET /housekeeping/reverify_domains` → control `POST /v1/internal/domains/reverify` |
| Re-check config | `config` database › `config/mabeldev` › `values`: `DOMAIN_REVERIFY_CALLER_SUBS` (xb500's account), optional `DOMAIN_REVERIFY_GRACE_DAYS` (14), `DOMAIN_REVERIFY_INTERVAL_HOURS` (20), `DOMAIN_REVERIFY_MAX_CHECKS` (100) |
| Audit trail | control's logs, `domain.*` audit events (list below) |

## Claim statuses

| Status | Locked | Auto-join | Registry doc |
| --- | :---: | :---: | :---: |
| `pending` | no | no | no |
| `verified` | yes | if `auto_join` | yes |
| `at_risk` | **yes** | **paused** | yes |
| `revoked` | no | no | no |

`revoked_by` says why a claim is revoked: an identity (an admin removed it),
`system:domain-reverification` (it lapsed), or `support:…` (you did, below).

## "Our domain is at risk"

The daily check resolved `opteryx-domain-verification.<domain>` and found no
matching TXT value. The claim is `at_risk` from `at_risk_since`, and lapses at
`grace_ends_at` (14 days) if a later check still finds it missing.

- **The lock stays; only auto-join pauses.** Losing the record usually means a
  DNS migration that dropped a record. Occasionally it means the domain
  changed hands, and then the new owner's sign-ups must not be joined to this
  account - which is why auto-join stops at once while the lock waits.
- Billing admins got a Studio notification at detection and get another at
  halfway. There is no email.
- **Fix:** republish the record (the value is on the claim, `record_value`,
  and never changes), then **Check DNS** on Billing › Domains. That recovers
  the claim at once (`domain.recovered`). Otherwise the next daily run does.
- "No such name" (NXDOMAIN) and "no TXT record here" (NoAnswer) are answers:
  the record is absent. (Before 2026-12-13 they were miscounted as failed
  lookups, so a deleted record never put a claim at risk.)
- A **failed** lookup (timeout, SERVFAIL) counts in `check_failures` and does
  nothing else: it never starts, advances or ends a grace period. If
  `check_failures` climbs while the record is visibly published, suspect our
  resolver, not the customer.
- After the grace period, `status: revoked`, `revoked_by:
  system:domain-reverification`, the lock is gone and admins are notified.
  Nobody was moved. Publishing the record and **Check DNS** verifies it again.

## "Someone else has verified our domain" (a dispute)

Only one account can hold a verified claim. The design's answer to a dispute is
**DNS**: whoever controls the domain's DNS controls the claim.

1. **The rightful owner removes the other account's TXT record.** Only the
   holder's value verifies the holder, and every account's value is
   different, so the record at `opteryx-domain-verification.<domain>` that
   matches the *holder's* `record_value` is theirs. Delete it.
2. The next daily check puts the holder's claim `at_risk`; 14 days later it
   lapses and the lock lifts. The holder's admins are notified at each stage
   and can't prevent it without the DNS.
3. The rightful owner then claims and verifies as normal. (They can't *add*
   the domain until the lapse: claiming a domain another account holds is
   refused.)

This takes about two weeks, needs no support action, and can't be abused by
anyone who doesn't control the DNS. Prefer it.

**If it can't wait** - an active impersonation, or a holder that verified
through a DNS compromise that is now fixed - revoke the claim by hand. Do it
with the same transaction the API's release runs, so the claim, the registry
and their invariants stay consistent:

```python
# From a control.opteryx checkout, with credentials for mabeldev.
import time
from google.cloud import firestore
from app.routes.v1 import domains

db = firestore.Client(project="mabeldev", database="clients")
outcome = domains._commit_release(
    db.transaction(), db,
    "<holder account_id>", "<domain>",
    "support:<your name>: <ticket reference>",
    int(time.time()),
)
print(outcome)  # "revoked" expected
```

Pass the domain lowercased. That logs no audit event (the route does that, not
the transaction), so record what you did and why on the ticket. The actor
string is shown to the holder's billing admins ("Released on … by …"), so
keep it to your name and the ticket reference. Members of the holder's account stay where
they are. Tell the holder's billing admins.

There is no "override" to let one person sit in two organisations' domains, or
to force a claim through: that ticket (DOM-11) is deferred.

## "I'm told my addresses belong to more than one organisation"

`conflicting_claims`: the person has addresses in two domains held by two
different accounts (a work address from each of two employers). Nothing can
place them until it is resolved, and there is no override.

- Find the two holders from their addresses' domains in `verified_domains`.
- Usually one organisation should exempt the address: its billing admin adds
  it to **Exempt addresses** (`guest_allowlist`) under Edit policy. The other
  then holds them alone.
- There is no self-service way to unlink a sign-in, so if one address is a
  former employer's, exempting it is also the fix there.

Don't tell either organisation the other's name; the person can.

## "I can't be invited / can't create an account"

`domain_locked`. Their address is in a domain another billing account holds.
The refusal names the domain, never the holder.

- Expected behaviour: only the holder's admins can add them. If they shouldn't
  be locked (a contractor), the **holder** adds the address to Exempt
  addresses.
- If the person says nobody they know runs Opteryx: find the holder in
  `verified_domains/<domain>` and check it is plausibly the domain's owner. If
  not, it's a dispute (above).
- `email_unusable`: their sign-in carried no usable address. They need a
  sign-in whose provider shares the address.
- `claim_unavailable` (504): the lock couldn't be read; a Firestore blip.
  Retrying is right.

## "Auto-join isn't working"

In order:

1. Is the claim `verified`? `at_risk` pauses auto-join.
2. Is `auto_join` true, and `default_role` `member`?
3. Has the person **confirmed** an address in the domain - `email_confirmed:
   true` on the identity under `clients/{identity}/identities/*`? Provider
   "verified" flags don't count. They request a link from Billing; it is valid
   24 hours.
4. Do they already belong to, or have a pending invite on, any billing
   account? Self-join never moves anyone; the holder's admins use **People
   elsewhere › Move here**. A pending invite (even an expired one) shows on
   their Billing page with Accept / Decline - `GET /v1/invitations/me` as
   them returns it, with `blocked` if the lock would refuse the accept.
5. Is their address on the guest list? Guests are never joined.

`GET /v1/domains/me` as the person returns the same answer the web app shows.
A refused join with an unconfirmed address is audited as
`domain.assignment_blocked` with reason `email_not_confirmed`.

Default workspaces that were not granted are audited as
`domain.workspace_skipped` with a reason: `missing`, `unavailable`,
`not_this_accounts_workspace` (it isn't billed to the holder), `unreadable`,
`grant_failed`. The join stands.

## The daily re-check

- A failed run returns 500 from xb500 and files a catalog alert
  `domain-reverification` (one ticket, folded across days). A missed day
  changes nothing; the next run catches up, longest-unchecked first.
- 403 `no re-verification caller is configured` or `this identity may not run
  re-verification`: `DOMAIN_REVERIFY_CALLER_SUBS` doesn't hold the numeric
  unique id of the account xb500 runs as (currently the default compute
  account, `109805708368864229943`).
- Run it by hand: `gcloud scheduler jobs run domain-reverification --project
  mabeldev --location us-east1`. It is safe to repeat: each claim is checked at
  most once per interval, so an extra run mostly checks nothing.
- The run's counts are in both services' logs (`reverify_domains - {...}`,
  `domain_reverification.run - {...}`). `remaining > 0` means more claims were
  due than `DOMAIN_REVERIFY_MAX_CHECKS`; they go first next time.
- `divergences > 0`: a claim and the registry disagree about who holds a
  domain. The run logs `domain_reverification.divergence` with the details and
  **repairs nothing** - work out which side is right before touching either.

## Audit events

| Event | Actor | When |
| --- | --- | --- |
| `domain.claimed` | admin | added |
| `domain.verified` | admin | first verification |
| `domain.policy_changed` | admin | policy edit, with `before` / `after` |
| `domain.revoked` / `domain.released` | admin | removed (enforcing / pending) |
| `domain.cleared` | admin | a Lapsed (revoked) claim removed from the list (`DELETE …?clear=true`) |
| `domain.at_risk` | `system:domain-reverification` | record went missing |
| `domain.recovered` | scheduler or admin | record back |
| `domain.enforcement_disabled` | `system:domain-reverification` | grace period ran out |
| `domain.assignment_blocked` | the person, or the inviting admin | any refusal, with `reason` and `holding_account_id` |
| `domain.auto_joined` | the person | joined |
| `domain.workspace_skipped` | `domain:<domain>` | a default workspace not granted |
| `policy.created` | `domain:<domain>` | a default workspace granted |
| `domain.grandfathered`, `domain.migrated` | admin | People elsewhere decisions |

## What the lock does not do

Say this plainly to customers who ask: the lock is on **billing-account
membership**. It does not stop another organisation granting a locked person
access to one of *its* workspaces (only grants made at workspace creation are
checked), and it never removes or moves anyone by itself.
