# Email-domain auto-registration and domain locking — design

**Status: draft, awaiting human review. No implementation until reviewed.**

An organisation claims an email domain. Once the claim is verified, anyone
signing up with an address in that domain lands in that organisation's billing
account and its default workspaces, and cannot be placed in any other billing
account.

This builds on what already exists. `app/routes/v1/domains.py` already does
claim, DNS verification, release and the public-provider blocklist; what it does
not do is *enforce* anything, carry a policy, or survive two accounts racing for
the same domain. Roughly half of this document is therefore about closing the
gap between a claim that is recorded and a claim that is in force.

Read alongside [api-v2.md](api-v2.md) (data model, membership exclusivity,
cross-repo boundaries) and authenticate.opteryx's `docs/design/idp-policy.md`
(the registration side door this closes).

---

## 1. What already exists, and what it is missing

`app/routes/v1/domains.py`, today:

| Capability | State |
|---|---|
| `POST /v1/accounts/{id}/domains` — claim, idempotent, returns TXT record | done |
| `POST .../domains/{domain}/verify` — DNS TXT check, `hmac.compare_digest` | done |
| `GET .../domains`, `DELETE .../domains/{domain}` | done |
| Public-provider blocklist (`PUBLIC_EMAIL_DOMAINS`, 15 entries) | done |
| billing_admin-only authorisation on all four routes | done |
| Audit events `domain.claimed` / `domain.verified` / `domain.released` | done |
| One verified claim per domain (`_find_verified_holder`) | **query-based, racy** |
| Storage | `billing_accounts/{id}/domains/{domain}`, `verified: bool` |

Missing entirely:

1. **Policy on the claim** — no `auto_join`, `default_role`,
   `allow_subdomains`, no default-workspace list.
2. **Enforcement** — nothing anywhere reads a verified claim. An address in a
   locked domain can still be invited to a different billing account, and can
   still create its own account. The verified claim is currently decorative.
3. **A `status` field** — verification is a boolean, and release is a hard
   delete. There is no revoked state, so "revoking removes enforcement but
   leaves users where they are" has nowhere to be recorded, and the audit trail
   for a released domain loses the document it referred to.
4. **Re-verification** — a claim verified once stays verified forever, including
   after the TXT record is deleted and the domain changes hands.
5. **Email normalisation** — plus-addressing, case, and IDN/punycode. The
   domain *claim* side is lowercased and stripped; the lookup side does not
   exist yet, and `identity_email()` in `app/billing_accounts.py` returns the
   **first** email it finds across an identity's IdP links, which is not good
   enough for a lock decision.
6. **Tests.** `app/routes/v1/domains.py` has no test file. 399 lines, zero
   coverage. This is the largest single risk in the plan and DOM-1 addresses it
   before anything else changes.

### 1.1 Deviations from the brief, and why

Five places where the brief's shape does not survive contact with this codebase.
Each is a deliberate decision, not an omission.

**(a) `domain_claims` is not a new top-level collection.** Claims already live at
`billing_accounts/{account_id}/domains/{domain}`, with the domain as the document
ID and the owning account as the parent — so `billing_account_id`, `domain`
uniqueness-within-account, and `id` are all structural already. Adding a parallel
top-level collection would mean two sources of truth for the same fact. The brief's
`domain_claims` fields are added to the existing document instead.

**(b) A top-level registry *is* added, for uniqueness only.**
`verified_domains/{domain}` — one tiny document, created in a transaction, holding
nothing but the owning account id. This is the only way to get "one verified claim
per domain across the whole system" as an *invariant* rather than a hope; see §4.

**(c) `domain_claim_workspaces` is a field, not a collection.** The brief's
join table exists to hold `default_workspace_ids`. Workspaces here are named by
string, a claim will have a handful at most, and nothing needs to query "which
claims reference workspace X" — an array field on the claim document is the
right size for the problem.

**(d) The enforcement function cannot be called from sign-up, because sign-up is
in another repo.** The brief says to call `check_assignment` from sign-up, invites,
SSO/JIT provisioning and member-adding endpoints. In this fleet, sign-up is
register.opteryx and token mint is authenticate.opteryx, and api-v2.md is explicit
that register.opteryx gets **no** new dependency on this service — day-0
`billing_account` is `null` and membership is derived at mint time from the
`billing_accounts` collection group. There is no sign-up hook here to call.

The resolution (§6.1): membership is *never* written at sign-up, so auto-join is
not a sign-up-time action at all. It becomes a **first-sign-in action**, driven by
the new user's own verified JWT against a new endpoint in this service. That keeps
the dependency direction api-v2.md asked for, and it makes "require email
verification before the join takes effect" free rather than a new mechanism — the
JWT carries `email_verified`.

**(e) "Cannot be added to any other workspace" is only partly enforceable here.**
Workspace access in this fleet is not a membership list. It is per-identity grants
in `{workspace}/$policies/access`, written by `GRANT ... TO USER ...` planned in
opteryx-core and applied by `opteryx_access.capability` — outside this repo. This
design therefore enforces:

- the **billing-account lock** completely, at every membership write in this
  service (§6);
- the **genesis grant** path, which does live here
  (`app/routes/v1/access.py:create_genesis_policies`);

and explicitly **does not** cover ad-hoc `GRANT` of a locked-domain user into a
foreign workspace via SQL. That needs a check inside `opteryx_access`, filed as
DOM-9 (§10) and out of scope for the first release. The mitigation that makes this
acceptable in the meantime: a locked user cannot hold membership of a foreign
billing account, so a foreign grant gives them data access but no account
standing, no billing attribution, and nothing to administer — a narrower hole than
it first sounds, and one worth stating plainly rather than papering over.

---

## 2. Concepts

- **Claim** — an account's recorded intent to own a domain. Inert. Proves nothing.
- **Verified claim** — ownership proven by DNS TXT. Only a verified claim enforces
  anything. There is at most one per domain, system-wide.
- **At-risk claim** — verified, but the TXT record has since disappeared.
  Still enforcing, admins notified, grace period running.
- **Revoked claim** — was verified, now stops enforcing. Users stay exactly where
  they are. The document is kept so the audit trail still resolves.
- **Lock** — the consequence of a verified claim: an address in that domain may
  only hold membership of the claiming account.
- **Auto-join** — the other consequence, and separately switchable: a new user in
  that domain is placed into the account without an invite.

Lock and auto-join are deliberately independent. An organisation may want "nobody
with our domain ends up on a stray free account" (lock on) without "every new
hire is silently a member of our billing account before IT has heard of them"
(auto-join off). `auto_join: false` is the default for exactly that reason.

---

## 3. Data model

### 3.1 `billing_accounts/{account_id}/domains/{domain}` — extended

Existing fields (unchanged): `domain`, `claimed_at`, `claimed_by`,
`verified_at`.

```python
{
  # --- existing ---
  "domain": "customer.com",        # punycode, lowercase; == document ID
  "claimed_at": 1763000000,        # seconds (existing convention in this file)
  "claimed_by": "ginny",
  "verified_at": 1763000900,       # None until verified

  # --- replaces `verified: bool` ---
  "status": "verified",            # pending | verified | at_risk | revoked
  "verified": True,                # KEPT, dual-written; see §7 migration

  # --- policy ---
  "auto_join": False,              # default off, see §2
  "default_role": "member",        # "member" | "billing_admin"; see below
  "allow_subdomains": False,
  "default_workspaces": ["customer-analytics"],   # workspace names, not ids
  "guest_allowlist": ["contractor@customer.com"], # exact addresses, §8.4

  # --- re-verification (§5) ---
  "last_checked_at": 1763600000,
  "at_risk_since": None,           # set when the record goes missing
  "check_failures": 0,

  # --- revocation ---
  "revoked_at": None,
  "revoked_by": None,
}
```

`default_role` accepts only `member` or `billing_admin` — the same
`VALID_ROLES` set `app/routes/v1/members.py` enforces. `service_account` is
excluded structurally, as it is everywhere else in this service: a domain claim
must not be a way to mint machine identities.

`default_workspaces` holds workspace **names**, matching
`app/workspaces.py`'s `workspaces/{name}` keying. A name in this list that no
longer exists is skipped with an audit event, not an error — a deleted workspace
must not break every new hire's first sign-in.

`status` is the field enforcement reads. `verified` is kept in lockstep because
`_find_verified_holder` and any deployed reader still filter on it; §7 sequences
its removal.

### 3.2 `verified_domains/{domain}` — new, top-level

```python
{
  "account_id": "acc_7f2",
  "domain": "customer.com",
  "verified_at": 1763000900,
}
```

One document per verified domain, the domain as the document ID, in the
`(default)` database alongside `billing_accounts`. Created by a transactional
create-if-absent during verification and deleted on revocation. Nothing else
writes it.

Its entire purpose is uniqueness. Firestore has no unique constraints and no
cross-document validation, so "only one verified claim per domain" can only be
held by *making the domain a document ID* and creating it conditionally. See §4.

It is also the fast path for the enforcement lookup: one document read by key,
rather than a collection-group query with a composite index behind it.

### 3.3 Indexes

- `verified_domains` — none needed; every read is by document ID.
- `domains` collection group — the existing `(domain, verified)` filter in
  `_find_verified_holder` needs its composite index declared in opteryx-infra
  `firestore-terraform` if it is not already. That query becomes a
  reconciliation-only path once §3.2 lands (§4), but it must not be left
  depending on an index nobody declared, which is how it reads today.

### 3.4 Audit events

Via `logger.audit(...)`, matching the field contract in
`app/routes/v1/access.py:_audit_policy_change` and `app/idp_policy.py:audit_decision`
(these names are consumed by xb500.opteryx's log transforms — they are an
interface, not log decoration).

| Event | Emitted when | Exists today |
|---|---|---|
| `domain.claimed` | claim created | yes |
| `domain.verified` | verification succeeds | yes |
| `domain.released` | claim released | yes → becomes `domain.revoked` |
| `domain.policy_changed` | any policy field changed (with before/after) | new |
| `domain.at_risk` | TXT record missing on re-check | new |
| `domain.recovered` | record reappears before the grace period ends | new |
| `domain.enforcement_disabled` | grace period expired, lock lifted | new |
| `domain.auto_joined` | a user was placed by auto-join | new |
| `domain.assignment_blocked` | the lock refused a membership write | new |
| `domain.override_used` | platform admin override (§9) | new |
| `domain.grandfathered` | admin chose to leave existing users in place | new |
| `domain.migrated` | admin migrated an existing user in | new |

Every one carries `actor`, `account_id`, `domain`, `timestamp`, per the shape
`domains.py` already uses.

---

## 4. The uniqueness race, and how it is closed

Today `claim_domain` and `verify_domain` both call `_find_verified_holder`, then
write. Read-then-write with no transaction: two accounts that publish a valid TXT
record and call `verify` simultaneously can both pass the check and both end up
verified. The comment in `_find_verified_holder` says failing open "would let two
accounts verify the same domain" — correct, but the non-failing path has the same
outcome under concurrency.

It also cannot be fixed by making the query transactional: Firestore transactions
guard documents you read, and a query cannot guard a document that does not exist
yet.

**The fix is to make the domain a document ID.** Verification runs:

```
transaction:
    read verified_domains/{domain}
    if it exists and account_id != this account:  abort → 409
    create/set verified_domains/{domain} = {account_id, domain, verified_at}
    update billing_accounts/{id}/domains/{domain} → status=verified, verified=True
```

Both writes in one transaction. The loser of a race sees the document and gets a
409. Two accounts cannot both hold the domain, regardless of timing.

`_find_verified_holder`'s collection-group query stays, but demoted to
reconciliation: a periodic job (DOM-5) compares it against `verified_domains` and
reports divergence. It is no longer on the decision path for verification.

**The test double does not support transactions.** `tests/fakes.py` has
`FakeFirestore` with `collection`, `collection_group` and `batch`, and no
`transaction()`. `tests/test_firestore_double_matches_the_real_client.py` asserts
the double's surface matches the real client's, so adding transaction support
means extending both. That is DOM-2's first task and the reason DOM-2 is sized the
way it is.

---

## 5. Verification and re-verification

Claim and first verification are unchanged: HMAC-derived token (stable across
repeated claims, keyed on the account so a record published for one account cannot
verify the domain for another), TXT record at
`opteryx-domain-verification.{domain}`, `hmac.compare_digest` comparison, and the
existing careful split between "could not resolve" (retry) and "resolved, record
absent" (go and publish it). That distinction is worth preserving verbatim; it is
why this verification flow is not the usual flaky one.

**Re-verification** (new, DOM-5) runs as a scheduled job over every
`status in (verified, at_risk)` claim, at most daily per domain:

| Observation | Action |
|---|---|
| Record present | `last_checked_at` updated, `check_failures` → 0, `at_risk_since` cleared, `domain.recovered` if it had been at risk |
| DNS resolution failed | `check_failures` += 1. **Not** at-risk — a resolver failure is ours, not the customer's |
| Resolved, record absent | `status` → `at_risk`, `at_risk_since` set, `domain.at_risk` audited, billing admins notified via `app/notifications.py` |
| At risk for > 14 days | Enforcement disabled: `status` → `revoked`, `verified_domains/{domain}` deleted, `domain.enforcement_disabled` audited, admins notified again |

**An at-risk claim keeps enforcing.** The record disappearing is far more often a
DNS migration or a mistaken cleanup than a domain changing hands, and switching the
lock off the moment a TXT lookup comes back empty would hand every new sign-up in
that domain to a stray free account — the exact failure the lock exists to prevent.
Fourteen days of notified grace, then it lifts.

The grace period is config (`DOMAIN_REVERIFY_GRACE_DAYS`), as is the check
interval, following `get_config` convention throughout this service.

---

## 6. Flows

### 6.1 Sign-up and first sign-in — auto-join

Per §1.1(d), there is no membership write at sign-up, so auto-join happens on
first sign-in, driven by the user's own token.

```
1. User registers at register.opteryx with ginny@customer.com.
   No billing account. No change to register.opteryx. (api-v2.md: day-0 null.)
2. Email is verified by register.opteryx's existing confirm-email flow.
3. authenticate.opteryx mints a token. No membership row exists,
   so `billing_account` resolves to null — the normal free-plan state.
4. The web UI, on a token with `billing_account: null`, calls
   POST /v1/domains/self-join with that token.
5. This service:
   a. extracts the email from the token, requires `email_verified` is true,
      normalises it (§8), takes the domain
   b. reads verified_domains/{domain} (then the parent domain, if the
      claim allows subdomains)
   c. no verified claim, or auto_join false → 204, nothing happens
   d. claim found with auto_join → `check_assignment` (§6.5), then write
      an ACTIVE member row with the claim's default_role
   e. grant the claim's default_workspaces, via the same
      `create_genesis_policies`-adjacent path workspace creation uses
   f. audit `domain.auto_joined`
```

Three things about step (d).

**Active, not pending.** There is nothing for the user to accept — nobody invited
them. This is the same reasoning `new_genesis_member_doc` uses for an account
creator. A new doc shape, `new_domain_join_member_doc`, is added beside it:
`status: "active"`, `invited_by: "domain:customer.com"` so the audit trail says
how they got there, and `invite_expires_at: None`.

**The age gate still applies.** `min_age_ms` is snapshotted from the account's
`member_min_age_ms` and `eligible_at` stamped, exactly as `accept_invite` does. The
gate is anti-fraud and there is no reason a domain join should skip it. A new hire
cannot CRUD for 24h, consistent with every other way of becoming a member.

**`idp_bound` is stamped if the account has a policy**, same as `accept_invite`
does via `account_has_policy` / `set_idp_bound`. Missing this would mean a
domain-joined user silently escapes the account's sign-in requirements — which is
precisely the side door `docs/design/idp-policy.md` §5 is about, reopened from the
inside.

**`email_verified` is mandatory and non-negotiable.** Without it, anyone can
register with any address in a claimed domain and be auto-joined to that
organisation's billing account. If the claim is absent from the token, the join is
refused — absence is not proof.

**Why not do this at token mint in authenticate.opteryx?** It would need to write
memberships from the mint path, on a code path that runs on every refresh, in a
service api-v2.md deliberately keeps read-only with respect to billing. Rejected.

### 6.2 Invitation to another account

`invite_member` already refuses an invitee with a membership elsewhere
(`find_existing_membership`). It gains the domain check — and the check has to
come *first*, because the lock applies to an address that has no membership at
all, which is the case `find_existing_membership` returns `None` for.

```
POST /v1/accounts/acc_other/members  {identity: "ginny", email: "ginny@customer.com"}
→ check_assignment("ginny@customer.com", "acc_other", None)
→ 409 {"error": "domain_locked",
       "message": "ginny@customer.com belongs to a domain claimed by another
                   organisation; its administrators must invite them"}
→ audit domain.assignment_blocked
```

The error names the problem without naming the holding account. Which organisation
has verified `customer.com` is not something an arbitrary caller gets to
enumerate, for the same reason `DenialReason` codes never reach the caller in
`app/idp_policy.py`. The holding account **is** disclosed to a platform admin, and
in the audit event.

`accept_invite` re-runs the check as well. The window between invite and accept is
up to 7 days, and a claim can be verified inside it — the same reasoning that
already puts a `find_existing_membership` race guard in that handler.

### 6.3 Existing users when a claim is verified

Verification must never move anyone. It reports, and waits for a decision.

```
POST .../domains/customer.com/verify
→ 200 { ..., "affected_users": {"count": 3, "sample": [...]} }

GET .../domains/customer.com/affected
→ every identity with a verified email in this domain holding membership
   of a different billing account: {identity, email, account_id,
   account_name, role, added_at}

POST .../domains/customer.com/affected/{identity}
   {"action": "grandfather" | "migrate", "role": "member"}
```

- **`grandfather`** — writes `domain_exempt: true` on the user's existing member
  row and audits `domain.grandfathered`. The exemption is recorded on the row
  rather than inferred, so `check_assignment` can see it without a second lookup
  and an operator can see it when reading the document.
- **`migrate`** — removes the old member row, writes a new one on the claiming
  account, grants the default workspaces. Audited as `domain.migrated` with both
  account ids.

Four constraints on migration, all load-bearing:

1. **Nothing is deleted.** Workspaces owned by the old billing account keep
   billing to it. A migration moves a person, not data. Where that leaves an
   orphaned workspace is the admin's problem to see and solve, and
   `GET .../affected` reports it alongside the user so they can.
2. **A user who is the sole billing_admin of their old account cannot be
   migrated** until another admin exists there. Otherwise migration is a way to
   strand an account with billing obligations and nobody able to pay them.
3. **Service accounts are never migrated.** `member_is_person` is false for them,
   they have no email, and they are not in scope.
4. **Contact reassignment first.** `remove_member` already refuses to remove
   someone who is the contact for a service account; migration respects the same
   refusal rather than routing around it.

Until an admin decides, affected users are simply left alone — enforcement applies
to *new* assignments from the moment of verification, and to existing ones never.

### 6.4 Removal and revocation

- **Removing a user from a locked domain's account** — allowed, unchanged.
  They are then a user with no billing account, on the free plan, and
  `check_assignment` will refuse to place them anywhere else until the claim is
  revoked or an override is used (§9). This is the brief's intent and it is also
  what falls out naturally: no special case needed.
- **Revoking a claim** — `status` → `revoked`, `verified_domains/{domain}`
  deleted, `revoked_at`/`revoked_by` stamped, `domain.revoked` audited. No
  memberships change. The domain becomes claimable by anyone again, including the
  same account.

`DELETE /v1/accounts/{id}/domains/{domain}` changes behaviour here: today it hard
deletes the document. It becomes a revoke for a verified claim (document kept,
status changed) and stays a delete for a `pending` one — an unverified claim never
enforced anything, so there is no history worth keeping and no reason to leave
clutter blocking a re-claim.

### 6.5 `check_assignment` — the single enforcement point

One function, in a new module `app/domain_claims.py` (alongside
`app/billing_accounts.py` and `app/idp_policy.py` — store-and-rules modules, no
route logic, and per this repo's convention **no `HTTPException` outside
`app/routes/`**).

```python
@dataclass(frozen=True)
class AssignmentDecision:
    allowed: bool
    reason: Optional[str] = None        # DomainDenialReason code
    holding_account_id: Optional[str] = None   # never shown to the caller
    claim: Optional[dict] = None
    detail: dict = field(default_factory=dict)

def check_assignment(
    db,
    email: str,
    target_account_id: str,
    *,
    target_workspace: Optional[str] = None,
    existing_member: Optional[dict] = None,
    override: Optional[dict] = None,
) -> AssignmentDecision:
    ...
```

Decision order, first match wins (mirroring `idp_policy.evaluate`, so one reason
comes back and a denial never enumerates more than it must):

1. Email unparseable or absent → `deny(EMAIL_UNUSABLE)`. **Not** allow. An
   identity we cannot resolve an email for must not slip past the lock.
2. `existing_member` has `domain_exempt` → allow (grandfathered, §6.3).
3. Normalise (§8). No verified claim for the domain, or any parent domain
   permitted by `allow_subdomains` → allow. This is the overwhelmingly common
   answer and it costs one document read by key.
4. Claim's `guest_allowlist` contains this exact normalised address → allow,
   audit.
5. `holding_account_id == target_account_id` → allow.
6. `override` present and valid → allow, audit `domain.override_used` (§9).
7. Otherwise → `deny(DOMAIN_LOCKED)`.

**Called from** (every membership write in this service — the brief's "do not
scatter checks", enumerated so a reviewer can confirm the list is complete):

| Call site | File |
|---|---|
| `create_account` | `app/routes/v1/accounts.py` |
| `invite_member` | `app/routes/v1/members.py` |
| `accept_invite` | `app/routes/v1/members.py` |
| `self_join` (new) | `app/routes/v1/domains.py` |
| `migrate`/`grandfather` (new) | `app/routes/v1/domains.py` |
| `create_genesis_policies` | `app/routes/v1/access.py` — §1.1(e) |

Deliberately **not** called from service-account creation: a service account has
no email and is not a person.

`create_account` is the one that closes the registration side door. A user whose
domain is locked to someone else calling `POST /v1/accounts` gets a 409 pointing
them at their own organisation's admins, instead of a fresh free account with the
same corporate address — which is exactly the hole `domains.py`'s module docstring
describes and which, today, is still open because nothing enforces the claim.

**Firestore read failure fails closed, with the same asymmetry
`app/idp_policy.py:resolve` uses.** A membership write is rare and retryable;
letting one through because a lookup blipped is a lock silently off. `deny(
CLAIM_UNAVAILABLE)` → 504, consistent with `_find_verified_holder`'s existing
behaviour. This is cheap here precisely because, unlike IdP policy, it is not on
the token-mint hot path.

---

## 7. Migration plan

No backfill of user data, and no behaviour change until the final step. Domain
claims are the only documents touched, and there are very few of them.

**M1 — additive, no reader changes.** Deploy the extended document shape. New
claims get `status` and the policy fields; verification writes both `status:
"verified"` and `verified: True`. A one-off script (`scripts/backfill_domain_claims.py`,
following `scripts/backfill_billing_index.py`'s shape) sets `status` from
`verified` and the policy defaults (`auto_join: False`, `default_role: "member"`,
`allow_subdomains: False`, empty lists) on existing claims. Idempotent, re-runnable.

**M2 — the registry.** Same script creates `verified_domains/{domain}` for every
existing verified claim. If it finds two verified claims for one domain — possible
under the §4 race — it creates neither, reports both, and exits non-zero. A human
resolves that; the script must not pick a winner.

**M3 — verification becomes transactional.** `verify_domain` moves to the §4
transaction. From here, uniqueness is an invariant.

**M4 — enforcement on.** `check_assignment` is wired into the six call sites.
This is the only step with user-visible behaviour change, and it is a single
revertable deploy.

Ordering matters at exactly one point: M4 must follow M2, or enforcement reads a
registry that has not been populated and treats every locked domain as unclaimed.
M3 before M4 is preferable but not required.

**Rollback.** M1–M3 are additive and revert cleanly. M4 reverts by deploying with
the call sites removed; nothing it wrote needs undoing, since a membership created
by auto-join is an ordinary member row.

**Field removal.** `verified` is dropped only after a full re-verification cycle
has confirmed `status` and `verified` agree everywhere, and after
`_find_verified_holder` is rewritten against `status`. Separate ticket, separate
release.

---

## 8. Edge cases

### 8.1 Email normalisation

One function, `normalize_email`, used by every caller — claim-side and
lookup-side:

1. Trim, NFKC-normalise, lowercase the domain part. Lowercase the local part too:
   RFC 5321 says the local part is case-sensitive, and no mail provider in this
   fleet's customer base behaves that way. Treating `Ginny@` and `ginny@` as
   different people would be a lock that is trivially bypassed by holding shift.
2. Strip plus-addressing: `ginny+ci@customer.com` → `ginny@customer.com`. For the
   *lock* this is mandatory — the domain is what matters, and the local part is
   only used for the guest allowlist, where a plus-suffix must not be a bypass.
3. Punycode the domain via `idna.encode` (`encodings.idna` is not sufficient —
   it does not implement IDNA2008 and mishandles several scripts). `münchen.de`
   and `xn--mnchen-3ya.de` are the same claim. The claim side stores punycode;
   the lookup side converts before comparing. Note this adds `idna` as a
   dependency, which `requests` already brings in transitively.
4. Reject anything with no `@`, more than one `@`, or an empty part.

Mixed-script and confusable domains (`cusomer.com`, Cyrillic `с`) are **not**
addressed. They are a real phishing vector but they are a different problem — the
DNS TXT record still proves control of whatever was registered, and a lookalike
domain is locked to whoever proved they own it, which is correct. Flagged, not
solved.

### 8.2 Subdomains

`allow_subdomains: false` (default): `customer.com` matches only
`@customer.com`. `mail.customer.com` is a separate, separately-claimable domain.

`allow_subdomains: true`: a lookup for `@eu.mail.customer.com` walks up —
`eu.mail.customer.com`, `mail.customer.com`, `customer.com` — and takes the
**first** verified claim found. Most specific wins, so an explicit claim on a
subdomain overrides a parent's wildcard; a subsidiary with its own billing
account is the case that needs this.

Bounded at 5 levels, so a crafted 40-label address cannot turn one membership
write into 40 reads. A public-suffix-list check is **not** used (`domains.py`'s
existing comment is candid that its regex is not a PSL implementation). Instead the
blocklist (§8.3) is checked against every label group walked, so
`allow_subdomains` on a claim cannot be used to reach up to a suffix that should
never have been claimable.

### 8.3 Public-provider blocklist

`PUBLIC_EMAIL_DOMAINS` in `app/routes/v1/domains.py` already does this — 15
entries, checked in `_normalize_domain`, with a clear error. Two changes:

- **Move it to config**, as the brief asks: `get_config("PUBLIC_EMAIL_DOMAINS")`
  as a comma-separated list, falling back to the in-code frozenset as the default.
  A new free provider should not need a deploy of this service. The in-code set
  stays as the floor — an empty or malformed config value must not clear the
  blocklist.
- **Check it on the parent walk too**, per §8.2.

Verification re-checks the blocklist. A domain claimed before it was added to the
list must not be able to verify afterwards.

### 8.4 Guests and contractors

`guest_allowlist` on the claim: exact normalised addresses, exempted from the
lock. Edited by the claiming account's billing_admins, each change audited as
`domain.policy_changed`.

This is deliberately per-address rather than a pattern or a role. A pattern
(`*@contractors.customer.com`) is a second, unverified domain claim wearing a
different hat, and the point of the lock is that domains are proven rather than
asserted.

The brief's second option — "guest role in other workspaces if the org permits" —
is not implemented, because workspace-level access is grant-based and outside this
service (§1.1(e)). A locked user *can* already be granted into a foreign workspace
by SQL; nothing here needs to permit it. If DOM-9 ever closes that, a
`allow_guest_grants` flag on the claim is where it would be configured.

### 8.5 Users with several emails

`identity_email` in `app/billing_accounts.py` returns the first email across
`clients/{identity}/identities`. For a lock decision that is a coin toss. A new
`identity_emails` returns all of them, and the rule is:

- **Any** verified email in a locked domain → the lock applies.
- Two emails locked to **different** accounts → `deny(CONFLICTING_CLAIMS)`, audit,
  and the membership write fails with a message pointing at a platform admin.
  Guessing which employer wins is not this service's call.
- Unverified emails are ignored entirely, in both directions.

For the self-join path (§6.1) only the token's own verified email is used — that is
the address the user demonstrably controls right now, and it is the one that
determines which account they land in.

### 8.6 Races

| Race | Resolution |
|---|---|
| Two accounts verify one domain | §4 transaction. Loser gets 409 |
| Claim verified between invite and accept | `accept_invite` re-checks (§6.2) |
| Two concurrent self-joins for one user | Member document ID is the identity, so the second write is an idempotent overwrite of the same row |
| Self-join concurrent with an invite accept elsewhere | `find_existing_membership`'s existing guard; at worst one of them 409s |
| Revoke concurrent with an auto-join | Last write wins; a member row created microseconds before a revoke is simply a member, which is also what revocation's "users stay where they are" rule says |

### 8.7 A domain changing hands

No automatic transfer, ever. The new owner claims it, discovers the domain is held
(`409`), and either the previous holder revokes, or a platform admin intervenes
(§9) after whatever out-of-band checks that calls for. The re-verification job is
the mechanism that makes an abandoned claim lapse on its own (§5) — an acquired
domain whose old TXT record is gone goes at-risk, then stops enforcing after the
grace period, and becomes claimable.

Memberships are never affected. People do not move because a domain did.

---

## 9. Permissions

| Action | Who |
|---|---|
| Claim, verify, edit policy, revoke | billing_admin of the claiming account |
| List claims and their state | billing_admin of that account |
| List affected users, grandfather, migrate | billing_admin of the claiming account |
| Self-join | the user themself, with a verified email in the domain |
| Override the lock | platform admin, audited |

The first four reuse `_require_billing_admin` exactly as the existing routes do,
including its 404-not-403 treatment of a non-member (so account existence is not
probeable).

**Platform override.** This needs a platform-admin gate, which this service no
longer has. `require_admin_token` (the fleet-wide `sudo-password`) was replaced on
2026-11-21 by `require_notification_token`, which opens
`POST /v1/internal/notifications` only and accepts `sudo-password` only during
SEC-02's producer migration. **Don't reuse it here:** every notification producer,
including the worker that runs customer SQL, holds that secret. DOM-11 needs its
own gate on `sudo-password` (or its successor), refusing rather than permitting
when the secret can't be read. The override then looks like:

```
POST /v1/admin/domains/{domain}/override
  X-Admin-Token: <sudo-password>
  {"identity": "...", "target_account_id": "...", "reason": "...", "ttl_hours": 24}
```

It writes a short-lived `domain_overrides/{id}` document that `check_assignment`
consults at step 6. A `reason` is **required** — an override with no stated reason
is 400 — and both the grant and each use are audited as `domain.override_used`
with the admin's identity, the reason, and the TTL. Time-limited rather than
permanent, so a one-off exception cannot quietly become policy.

---

## 10. API sketch

### Existing, unchanged
```
GET    /v1/accounts/{account_id}/domains
POST   /v1/accounts/{account_id}/domains            {domain}
POST   /v1/accounts/{account_id}/domains/{domain}/verify
```
`GET` and `POST` responses gain the policy and status fields. `verify` gains
`affected_users`.

### Changed
```
DELETE /v1/accounts/{account_id}/domains/{domain}
```
Revoke (document kept, `status: "revoked"`, registry entry deleted) for a verified
claim; hard delete for a pending one. Response gains `"revoked": true` alongside
the existing `"released": true`, which is kept for one release so any deployed UI
does not break.

### New
```
PATCH  /v1/accounts/{account_id}/domains/{domain}
       {auto_join?, default_role?, allow_subdomains?, default_workspaces?,
        guest_allowlist?}
   → 200, the updated claim. billing_admin. Audits domain.policy_changed
     with before/after. 409 if the claim is not verified — there is no point
     configuring enforcement for a claim that does not enforce.

GET    /v1/accounts/{account_id}/domains/{domain}/affected
   → 200 {count, users: [{identity, email, account_id, account_name, role,
          added_at, migratable, blockers: [...]}]}
     `migratable` is false with `blockers` naming why (sole billing_admin of
     the other account, service-account contact) — §6.3.

POST   /v1/accounts/{account_id}/domains/{domain}/affected/{identity}
       {"action": "grandfather" | "migrate", "role": "member"}
   → 200 {identity, action, from_account_id, to_account_id}
   → 409 if not migratable

POST   /v1/domains/self-join
       (no body; the token is the input)
   → 200 {account_id, role, workspaces: [...]}   joined
   → 204                                          no claim, or auto_join off
   → 403 email_not_verified
   → 409 already a member of a billing account
   → 409 domain_locked  (claim exists for another account, auto_join off —
         they need an invite from that account's admins)

GET    /v1/domains/lookup?email=...
   → 200 {locked: bool, auto_join: bool, same_account: bool}
     Booleans only — never the holding account id. For the sign-up and invite
     UIs, so a form can say "your organisation manages this domain" before a
     409. Authenticated; rate-limited; deliberately not enumerable.

POST   /v1/admin/domains/{domain}/override     (X-Admin-Token)
       {identity, target_account_id, reason, ttl_hours}
   → 201 {override_id, expires_at}
```

Error bodies follow the structured shape `verify_domain` already uses —
`{"error": "<code>", "message": "...", ...}` — with codes `domain_locked`,
`email_not_verified`, `conflicting_claims`, `claim_unavailable`,
`public_email_domain`, `domain_held_by_another_account`.

---

## 11. Test plan

`app/routes/v1/domains.py` has **no tests today**. The plan therefore starts by
covering what exists, before changing it.

### 11.1 Unit — `tests/test_domain_claims.py` (new)

`check_assignment`, as a pure-ish function over a seeded `FakeFirestore`. This is
the single enforcement point, so it gets the most tests, in the style of
`tests/test_idp_policy_evaluate.py` (which is the right model: table-driven over
one decision function).

- No claim → allowed. The common case, asserted first.
- Pending / at-risk / revoked claim → allowed (pending, revoked), denied
  (at-risk still enforces).
- Verified claim, same account → allowed.
- Verified claim, different account → denied, `DOMAIN_LOCKED`, and the
  **holding account id is absent from the message** (an explicit assertion, since
  that is a disclosure property, not an implementation detail).
- `domain_exempt` on the existing member row → allowed.
- Address in `guest_allowlist` → allowed; `ginny+x@` against an allowlisted
  `ginny@` → allowed (normalisation); `ginny@` against an allowlisted
  `ginny+x@` → allowed (both sides normalise).
- Subdomains: off → `@mail.customer.com` unaffected by a `customer.com` claim;
  on → matched; a subdomain's own claim beats the parent's; the 5-level walk
  bound; a blocklisted parent is not reachable by walking.
- Normalisation: `GINNY@CUSTOMER.COM`, `ginny+ci@`, `münchen.de` vs its punycode,
  trailing dot, trailing whitespace.
- Unparseable / absent email → **denied**. Asserted explicitly as a fail-closed
  property, with a comment, because a future refactor "simplifying" it to allow
  would silently disable the lock for every identity with no email.
- Firestore raising → denied, `CLAIM_UNAVAILABLE`. Same reasoning.
- Several emails: one locked → denied; two locked to different accounts →
  `CONFLICTING_CLAIMS`; unverified locked email → ignored.
- Valid override → allowed and audited; expired override → denied.

### 11.2 Unit — normalisation and doc shapes

- `normalize_email` / `normalize_domain` tables, including the IDN cases.
- `new_domain_join_member_doc`: active, age-gate fields stamped,
  `invited_by: "domain:<domain>"`, `invite_expires_at: None`, and — asserted —
  role never `service_account`.

### 11.3 Integration — `tests/test_domains_endpoints.py` (new, DOM-1)

Covers today's behaviour first, with `tests/fakes.py`'s double and the
monkeypatched `_lookup_txt_records` the module was written to allow, following
`tests/test_members_endpoints.py`'s shape:

- claim → 201 with the TXT record; re-claim → idempotent, same token, verification
  preserved; non-admin → 403; non-member → 404; unknown account → 404.
- public provider → 400; malformed domain → 400; `*.` prefix stripped; trailing
  dot stripped.
- verify: record present → 200 and verified; record absent → 400
  `record_not_found`; DNS raising → 400 `dns_lookup_failed`; token for another
  account present → not accepted; already verified → idempotent 200.
- claim a domain another account has verified → 409; claim one another account has
  merely *claimed* → 201 (a claim proves nothing).
- release/revoke → audited; revoke leaves memberships untouched (asserted by
  reading the member rows after).

Then the new surface: `PATCH` policy, `affected`, grandfather, migrate, self-join,
lookup, override.

### 11.4 Integration — enforcement at each call site

One test per call site, so a removed check fails a named test:

- `create_account` by a locked-domain user → 409, and **no account document
  written** (asserted on the store, not just the status code).
- `invite_member` of a locked address into another account → 409, no member row.
- `accept_invite` where the claim was verified after the invite → 409.
- Same four, for an address in the claiming account → still succeed.
- `create_genesis_policies` with a locked-domain grantee into a foreign
  workspace → refused.
- Service-account creation → **unaffected**, asserted, since that is a
  deliberate exemption and a future reader will wonder.

### 11.5 Integration — auto-join

- self-join with a verified claim and `auto_join: true` → active member row, right
  role, default workspaces granted, `domain.auto_joined` audited.
- `email_verified` false or absent → 403, no member row. Two separate tests;
  absent is the one a refactor breaks.
- `auto_join: false` → 409, no member row.
- Already a member elsewhere → 409.
- Account with an IdP policy → `idp_bound` stamped.
- Age gate → `eligible_at` is `added_at + member_min_age_ms`.
- A `default_workspaces` name that does not exist → joined anyway, skipped
  workspace audited.

### 11.6 Transaction and uniqueness — DOM-2

Needs `FakeFirestore.transaction()` plus `create()`, and a corresponding update to
`tests/test_firestore_double_matches_the_real_client.py`.

- Two sequential verifies of one domain by different accounts → second 409.
- A simulated concurrent verify (the second transaction sees the registry
  document appear mid-flight) → one winner, one 409, and
  `verified_domains/{domain}` holds the winner.
- Registry and claim land together: a transaction aborted partway leaves neither.

### 11.7 Re-verification — DOM-5

- Record present → `last_checked_at` updated, failures reset.
- DNS failure → `check_failures` incremented, status unchanged, **not** at-risk.
- Record absent → at-risk, admins notified, **still enforcing** (asserted via
  `check_assignment` after the check runs — the behavioural assertion, not the
  field).
- At-risk past the grace period → enforcement off, registry entry deleted,
  notified.
- Record reappears inside the grace period → recovered, `at_risk_since` cleared.

### 11.8 Existing suites

`tests/test_authorization_invariants.py` is the natural home for one more
invariant: every route that writes a member row calls `check_assignment`. If that
can be asserted structurally there (the file already reasons about authorisation
across routes as a set), it is worth more than any individual test above, because
it fails when someone adds a *seventh* membership write and forgets.

---

## 12. Task breakdown

`DOM-*`, following `docs/design/implementation-tickets.md`'s convention. Each is
independently shippable and separately revertable.

```
Phase 0 — no behaviour change
  DOM-1  tests for the domains routes as they are today
  DOM-2  transaction support in the Firestore double

Phase 1 — schema (needs DOM-1)
  DOM-3  claim document: status + policy fields, backfill script, PATCH route

Phase 2 — needs DOM-3 (and DOM-2 for DOM-4)
  DOM-4  verified_domains registry + transactional verify
  DOM-5  re-verification job, at-risk state, notifications
  DOM-6  app/domain_claims.py: check_assignment, normalisation, no call sites yet

Phase 3 — needs DOM-6 (DOM-7 also needs DOM-4)
  DOM-7  wire enforcement into the six call sites       ← behaviour change
  DOM-8  self-join + auto-join
  DOM-10 affected-users listing, grandfather, migrate
  DOM-11 platform admin override

Phase 4
  DOM-12 admin UI (separate repo)
  DOM-13 docs: api-v2.md, implementation-tickets.md, operator runbook
  DOM-9  opteryx_access: block foreign GRANT of a locked user (separate repo)
```

---

**DOM-1 — Tests for the existing domain routes.** `tests/test_domains_endpoints.py`
per §11.3's first half. No production code. Ships alone, immediately, and is the
prerequisite for touching a 399-line untested module at all.

**DOM-2 — Transactions in the test double.** `FakeFirestore.transaction()`,
`FakeDocumentRef.create()`, and the parity test updated. No production code.
§11.6's prerequisite.

**DOM-3 — Claim schema and policy.** `status` (dual-written with `verified`),
`auto_join`, `default_role`, `allow_subdomains`, `default_workspaces`,
`guest_allowlist`, re-verification fields. `PATCH .../domains/{domain}`.
`scripts/backfill_domain_claims.py`. `domain.policy_changed` audit. Blocklist moved
to config with the in-code floor. Nothing reads the policy yet. Migration M1.

**DOM-4 — Registry and transactional verify.** `verified_domains/{domain}`,
`verify_domain` moved to the §4 transaction, `_find_verified_holder` demoted to
reconciliation, backfill extended to populate the registry (and to refuse a
pre-existing duplicate). Migrations M2–M3. Needs DOM-2 to be testable.

**DOM-5 — Re-verification.** The scheduled check, `at_risk`/grace/disable
transitions, admin notifications via `app/notifications.py`, four new audit events.
Independent of enforcement — useful on its own, since it is what makes an abandoned
claim lapse.

**DOM-6 — The enforcement service.** `app/domain_claims.py`:
`AssignmentDecision`, `DomainDenialReason`, `check_assignment`, `normalize_email`,
`normalize_domain`, `identity_emails`. Fully unit-tested (§11.1–11.2), **called
from nowhere**. The whole point of shipping it alone is that a pure function with
no call sites is reviewable on its merits and risk-free to land.

**DOM-7 — Enforcement on.** The six call sites, `domain.assignment_blocked`,
the structured error bodies, §11.4's tests, and the invariant test in §11.8.
Migration M4. **The only behaviour-changing ticket, and a single revertable
deploy.**

**DOM-8 — Auto-join.** `POST /v1/domains/self-join`,
`new_domain_join_member_doc`, default-workspace grants, `idp_bound` propagation,
age-gate stamping, `GET /v1/domains/lookup`, `domain.auto_joined`. §11.5's tests.

**DOM-9 — Foreign GRANT blocking** (opteryx_access, separate repo). The §1.1(e)
gap. Needs its own design pass in that repo; filed here so the gap is tracked
rather than forgotten.

**DOM-10 — Affected users.** The listing, `migratable`/`blockers`, grandfather
(`domain_exempt`), migrate, and the four §6.3 constraints. Admin-facing and
operationally the most delicate ticket here — it moves people between accounts —
which is why it is last among the user-visible ones and strictly after the lock
itself works.

**DOM-11 — Platform override.** `POST /v1/admin/domains/{domain}/override`,
`domain_overrides/{id}` with a TTL, required reason, a platform-admin gate (not `require_notification_token`),
`domain.override_used` at grant and at use.

**DOM-12 — Admin UI** (web repo). Claim, show the TXT record, verify, policy
editor, at-risk banner, affected-users review screen.

**DOM-13 — Docs.** api-v2.md's Data model and Endpoints sections,
implementation-tickets.md, and an operator runbook: how to resolve a disputed
domain, how to use an override, what an at-risk claim means.

---

## 13. Open questions for review

1. **Is first-sign-in self-join (§6.1) acceptable, or should register.opteryx gain
   a billing.opteryx dependency after all?** Self-join keeps api-v2.md's dependency
   direction and makes email verification free, at the cost of a user being briefly
   accountless between registration and first sign-in — and of depending on the web
   UI making the call. The alternative is a `POST /v1/domains/auto-join` called by
   register.opteryx with a service credential, which is more immediate and
   contradicts a decision api-v2.md states explicitly. **Recommendation:
   self-join.**
2. **Is 14 days the right at-risk grace period, and should an at-risk claim really
   keep enforcing?** §5 argues yes to both. The opposite choice is defensible if
   losing a domain to an acquisition is considered more likely than a botched DNS
   migration.
3. **`auto_join` default.** Proposed off (§2), so verifying a domain never silently
   starts adding people. It does mean the brief's headline behaviour needs one more
   deliberate click.
4. **Should `default_role: "billing_admin"` be allowed at all?** It is accepted in
   §3.1 for symmetry with `VALID_ROLES`, but a claim that makes every new hire a
   billing admin is almost certainly a misconfiguration. Restricting it to `member`
   costs nothing anyone is likely to want.
5. **Does blocking `create_account` (§6.5) need a softer landing?** As specified, a
   locked user gets a 409 naming no account. That is the right disclosure posture
   and a poor user experience. `GET /v1/domains/lookup` lets the UI pre-empt it,
   which only helps if the UI calls it.
6. **DOM-9's gap** (§1.1(e)) — accept it for the first release, or block on the
   opteryx_access change? The recommendation is to accept it, on the grounds that
   the billing-account lock is the load-bearing half, but that is a judgement about
   risk appetite rather than a technical conclusion.
