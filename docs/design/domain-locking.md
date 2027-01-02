# Email-domain auto-registration and domain locking — design

**Status: the six open questions were reviewed and decided on 2026-12-10 — see
§13. DOM-1 and DOM-2 (test-only), DOM-3 (schema, policy route), DOM-4
(registry, transactional verify), DOM-5 (re-verification), DOM-6 (the
enforcement function, called from nowhere) and the DELETE-to-revoke change (§6.4)
are built and pushed; none changes sign-up or membership behaviour. **DOM-7 (the
lock on) is pushed.** Production had no domain claims at all when it shipped, so
it locked nobody on day one; the first verified claim is the lock's first real
use — see DOM-7's "Done" note. **DOM-8 (auto-join) is pushed**; its proof of an
address is `email_confirmed`, not the token (see DOM-8's "Done" note). **DOM-10
(affected users) is pushed; DOM-11 (platform override) is deferred. DOM-12
(admin UI) is built.** Not yet done in
production: the backfill that carries M1 and M2 (no claim predates DOM-4, so
there is nothing for it to carry). DOM-5's daily re-check is scheduled through
xb500 - see DOM-5's "Done" note.
DOM-9 is parked, DOM-11 deferred; DOM-13 (docs) is done.**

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
6. **Tests.** Thinner than they looked from the file list, though not absent: an
   earlier draft of this document said the module had zero coverage, which was
   wrong. Eleven tests for it lived in `tests/test_idp_policy_endpoints.py`,
   written alongside the IdP policy routes, covering claim, verify and the
   cross-account rules. Nothing covered release, the listing, the 403/404 split
   on most routes, the audit events, or the fail-closed holder lookup. DOM-1
   (done) moved those eleven into `tests/test_domains_endpoints.py` and filled
   the gaps — §11.3.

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
foreign workspace via SQL.

That gap is accepted, and on reflection it is probably not a gap in this feature at
all. For a locked user to be granted into a foreign workspace, somebody who owns
that workspace has to deliberately issue `GRANT ... TO USER ...`. That is not the
locked user slipping the lock — it is another organisation choosing to share data
with an outside address, which already works that way today, for every identity,
with or without domain locking. Nothing here makes it worse; it simply does not fix
it.

So the real question is not "does domain locking leak?" but **"should this platform
permit cross-organisation workspace grants at all?"** — which predates domain
locking, outlives it, and deserves its own decision rather than arriving as an
enforcement detail inside this one. DOM-9 (§12) is reframed accordingly: a question
to answer in `opteryx_access`'s own terms, not a patch to this design.

What a locked user still cannot obtain is the part that matters: membership of a
foreign billing account, billing attribution, invoices, or anything to administer.
And the genesis path — a workspace created with its members, which is how
workspaces normally acquire users — *is* covered here. What remains is stated
plainly rather than papered over, and DOM-13 carries it into the customer-facing
documentation so "domain locking" is not read as covering workspace grants it does
not cover.

---

## 2. Concepts

- **Claim** — an account's recorded intent to own a domain. Inert. Proves nothing.
- **Verified claim** — ownership proven by DNS TXT. Nothing enforces until a claim
  reaches this state (or lapses from it into at-risk, below). There is at most one
  per domain, system-wide.
- **At-risk claim** — verified, but the TXT record has since disappeared. The
  lock still applies; auto-join is suspended. Admins notified, grace period
  running. §5 argues for that split.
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
  "default_role": "member",        # "member" ONLY; see below
  "allow_subdomains": False,
  "default_workspaces": ["customer_analytics"],   # workspace names, not ids
  "guest_allowlist": ["contractor@customer.com"], # exact addresses, §8.4
  "contact_hint": None,            # optional support address, §6.5

  # --- re-verification (§5) ---
  "last_checked_at": 1763600000,
  "at_risk_since": None,           # set when the record goes missing
  "check_failures": 0,
  "at_risk_notices": [],           # DOM-5: notices sent this episode

  # --- revocation ---
  "revoked_at": None,
  "revoked_by": None,
}
```

**`default_role` accepts `member` and nothing else.** It is deliberately
narrower than `VALID_ROLES` in `app/routes/v1/members.py`, which exists for an
admin deliberately naming a person. A billing_admin can change the payment
method, read invoices, and invite and remove members; granting that
automatically to anyone who registers with the right email suffix is privilege
escalation by sign-up, applied to people nobody has vetted individually. An
organisation wanting a second admin promotes one with a single `PATCH`, so
nothing is lost — and widening the accepted set later is trivial, where
narrowing it after a customer depends on it is not. `service_account` is
excluded for the same structural reason it is everywhere else in this service: a
domain claim must not be a way to mint machine identities.

Validated in two places, because they are reachable independently: the `PATCH`
route (§10) rejects anything else with a 400, and the join path (§6.1) refuses
to write a member row with any other role even if one somehow reached the
document.

`contact_hint` is an optional address — `it-help@customer.com` — that the
claiming organisation chooses to publish in the refusal a locked user gets from
`POST /v1/accounts` (§6.5). Empty by default, and opt-in by construction: the
only party who can set it is the one whose contact details it is.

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
**`clients`** database (`CLIENTS_FIRESTORE_DATABASE`) alongside `billing_accounts`.
An earlier draft said `(default)`; that is where a stale copy of
`billing_accounts` lives, not the live one, and §4's transaction has to write the
registry and the claim together, which Firestore cannot do across databases.
Created by a transactional create-if-absent during verification and deleted on
release (or revocation). The backfill (M2) creates it for claims verified before
it existed. Nothing else writes it.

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
`app/routes/v1/access.py:_audit_policy_change` and authenticate.opteryx's `app/idp_policy.py:_audit`
(these names are consumed by xb500.opteryx's log transforms — they are an
interface, not log decoration).

| Event | Emitted when | Exists today |
|---|---|---|
| `domain.claimed` | claim created | yes |
| `domain.verified` | verification succeeds | yes |
| `domain.released` | pending claim deleted | yes — now only for claims that never enforced |
| `domain.revoked` | enforcing claim released by an admin (§6.4) | new (built) |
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

**As built (DOM-4), not yet.** Until M2 has run, a domain verified before the
registry existed has no registry document, and the registry alone would answer
"nobody holds it". So the early check (`_current_holder`, before DNS) asks the
registry and *then* the old query, and either failing is a 504. The transaction is
still what makes the decision stick. Taking the query off the request path is for
after M2's report comes back clean and a re-verification run (DOM-5, which now
logs and counts every divergence) has reported none — a small change of its own,
not yet assigned.

**The test double now supports transactions (DOM-2, done).** It did not, and an
earlier draft of this section said the parity test already held the double's
methods to the real client's — it held only the client *factory's* signature.
Both are now true. What DOM-4 needs to know to build on it:

- **Use the real `@firestore.transactional` decorator, unchanged.**
  `FakeTransaction` implements the private members that decorator's retry loop
  runs through, so the loop under test is the one production runs. The parity
  test drives the real decorator over the double, so a library upgrade that
  changes those members fails there by name.
- **Read by key, with `ref.get(transaction=transaction)`.** That is the eager
  form. `transaction.get(ref)` returns a *generator*, in the real client and the
  double alike — using it as a snapshot is a production bug the double now
  reproduces. Queries inside a transaction are deliberately not emulated, and
  §4's design never needs one: the registry is read by document ID.
- **Write the registry with `transaction.create`**, which fails the whole commit
  with the real `AlreadyExists` if the document exists. Belt and braces with the
  read: the read decides the 409, and `create` makes a stale decision impossible
  to commit rather than merely unlikely.
- **`FakeFirestore.interleave(fn)`** runs `fn` just before the next transaction
  commits — how a test puts a competing verification between a transaction's read
  and its commit. The double detects that what was read has moved, raises the real
  `Aborted`, and the real decorator re-runs the function against the new state.
  `tests/test_firestore_double_transactions.py` plays out exactly §4's race this
  way, with a sketch of the verification step, as the template for DOM-4's route
  test.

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

**An at-risk claim keeps the lock and suspends auto-join.** Not one or the other,
and this is the only place in the design where the two switches (§2) are driven
apart by something other than an admin's choice. The reason is that they fail in
opposite directions when a domain has genuinely changed hands.

Take the case the grace period exists for: Acme sells `customer.com` to Beta, and
the TXT record goes away. For the fourteen days that follow —

- **The lock still blocking** is an inconvenience. Beta cannot claim the domain
  yet, and Beta's people cannot be invited into Beta's own account. Nothing moves,
  nobody sees anything they should not, and an admin gets an email about it.
- **Auto-join still running** is a cross-organisation leak. Beta's new hires sign
  up with `@customer.com` and land inside *Acme's* billing account and workspaces.

Whereas in the overwhelmingly more common case — a DNS migration, or someone
tidying up TXT records they did not recognise — switching the lock off the moment a
lookup comes back empty would hand every new sign-up in that domain to a stray free
account, which is the exact failure the lock exists to prevent.

So the lock, whose worst case is an annoyed admin, rides out the grace period; and
auto-join, whose worst case is one organisation's staff appearing inside another's
account, stops at the first missing record and resumes on recovery. A suspended
auto-join is not a status of its own — `check_assignment` reads `at_risk` as
enforcing, and the self-join path (§6.1) treats it as `auto_join: false`.

The grace period is config (`DOMAIN_REVERIFY_GRACE_DAYS`), as is the check
interval, following `get_config` convention throughout this service. The number
itself is fairly arbitrary; **the notification cadence matters more** — at
detection, at the halfway point, and at expiry. A single email on day zero will be
missed, and an expiry nobody expected is how this turns into a support ticket about
sign-ups mysteriously scattering.

**As built (DOM-5)**, `app/domain_reverification.py`:

- **Trigger:** `POST /v1/internal/domains/reverify`, run once per call, meant to be
  called daily by Cloud Scheduler. Opened only by a Google OIDC token for
  `DOMAIN_REVERIFY_OIDC_AUDIENCE` from a service account whose numeric `sub` is in
  `DOMAIN_REVERIFY_CALLER_SUBS`, the way dispatch.opteryx's `/tick` is. Closed to
  everyone while that list is empty. **Not** the notification producers' shared
  secret: the worker that runs customer SQL holds that, and it must not be able to
  start a job that can lift a lock.
- **Cadence:** a claim is re-checked once `DOMAIN_REVERIFY_INTERVAL_HOURS` (default
  20, deliberately under a day, so a daily trigger that fires early never skips a
  day) have passed since its last check. At most `DOMAIN_REVERIFY_MAX_CHECKS`
  (default 100) per run, longest-unchecked first. Bad or non-positive config falls
  back to the default: a grace period of 0 would revoke everything at risk.
- **Expiry needs evidence.** The grace period ends only on a run that resolved the
  name and still found no record. A DNS failure changes `check_failures` and
  nothing else, so an outage of ours can never lift a customer's lock.
- **Expiry** sets `status: "revoked"` *and* `verified: False` (the old query still
  reads the boolean), stamps `revoked_by: "system:domain-reverification"`, and
  deletes the registry document if it names this account. Re-verifying a lapsed
  claim through the normal route restores it and clears the lapse fields.
- **Notices** are worked out from state each run, not fired at transitions:
  `detected` while at risk, `halfway` once half the grace period has passed (even
  between checks), `expired` for a claim this job revoked. Recorded in
  `at_risk_notices` only once every active billing admin's bell is written, and
  sent under ids fixed per stage and episode, so a failed or repeated run neither
  loses nor duplicates one. The detection notice mentions auto-join only if the
  claim had it on.
- **Each transition is a transaction** that stands down if the claim moved since
  the run read it: released, or re-verified by its admin. No notice is sent from a
  state the run did not write.
- **Reconciliation** is in the same pass: an enforcing claim with no registry
  document naming its account, or a registry document with no enforcing claim, is
  logged as an error and counted, and repaired by nobody.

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
   c. no claim in verified or at_risk → 204, nothing happens
   d. claim found, but auto_join false or at_risk (§5) → 409
      domain_locked with the claim's contact_hint. They cannot self-join
      AND cannot create their own account, so a bare 204 would leave them
      with nothing to act on
   e. claim found with auto_join, not at risk → `check_assignment` (§6.5),
      then write an ACTIVE member row with the claim's default_role
   f. grant the claim's default_workspaces, via the same
      `create_genesis_policies`-adjacent path workspace creation uses
   g. audit `domain.auto_joined`
```

Three things about step (e).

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

**`POST /v1/accounts` is the second trigger, and it is not optional.** As described
so far, auto-join happens only if a client calls `/self-join` — so if the web UI
does not, auto-join silently never happens and nothing surfaces the fact. That is
too much of the feature resting on one caller remembering.

So `create_account` (§6.5) does double duty: a user whose domain is locked to
another account with `auto_join` on is **joined** rather than refused. They asked
for a billing account; they get the right one. This needs no client cooperation, it
is triggered by the thing a new user actually does when they find they have no
account, and it puts the lock and the join on one code path instead of two that
have to agree.

`/self-join` remains the better path when it is called — it fires at first sign-in
rather than waiting for someone to go looking for the Create Account button — but it
is now the fast path, not the mechanism.

**Rejected alternatives.** *At token mint, in authenticate.opteryx:* it would need
to write memberships from the mint path, which runs on every refresh, in a service
api-v2.md deliberately keeps read-only with respect to billing. *Called by
register.opteryx at confirm-email time:* more immediate, but it inverts a
dependency api-v2.md states outright — "register.opteryx itself needs **no** new
access to billing.opteryx … the only integration point is email, and it's
billing.opteryx that depends on register.opteryx, not the reverse" — and it would
need a service-to-service credential, where the one existing integration between
those two services (REG-2's invite email) deliberately forwards the calling human's
own JWT rather than minting one. Fighting that grain twice, to save a user one
click, is not a trade worth making.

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

**As built.** `_commit_release` decides in one transaction:

| Claim is | DELETE does | Audit | Response |
|---|---|---|---|
| `verified` or `at_risk` | `status: "revoked"`, `verified: False`, `revoked_at`/`revoked_by` (the caller) stamped; every other field kept | `domain.revoked` | `{"released": true, "revoked": true}` |
| `pending` | document deleted | `domain.released` | `{"released": true, "revoked": false}` |
| already `revoked` | nothing — a second DELETE must not erase what the first kept | none | `{"released": true, "revoked": true}` |
| missing | 404, unless the registry names this account (orphan), which is cleared | `domain.released` | as pending |

In every row the registry document is deleted if, and only if, it names this
account. A revoked claim stays in `GET …/domains` with `status: "revoked"`; there
is deliberately no way to delete it through the API. Re-claiming it with `POST`
returns the revoked document unchanged (claim is idempotent), and `verify` works on
it directly — DOM-5's verify already clears `revoked_at`/`revoked_by`. A revoke that
races the re-verification job's own expiry finds `revoked` on retry and leaves the
job's record, and its actor, alone.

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
3. Normalise (§8). No claim in `verified` **or** `at_risk` for the domain, or for
   any parent domain permitted by `allow_subdomains` → allow. This is the
   overwhelmingly common answer and it costs one document read by key. `at_risk`
   counts as enforcing here; §5 is where that is argued, and this function is the
   half of it that keeps applying.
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

`create_account` is the one that closes the registration side door, and it is
where the enforcement and the auto-join meet. A user whose domain is locked to
someone else no longer gets a fresh free account with the same corporate address —
the hole `domains.py`'s module docstring describes and which, today, is still open
because nothing enforces the claim. What they get instead depends on the claim:

| Claim state | `POST /v1/accounts` by a locked-domain user |
|---|---|
| `auto_join: true`, not at risk | **Joined** to the claiming account (§6.1's second trigger). 200, not 201, with the account they are now in |
| `auto_join: false`, or at risk | 409 `domain_locked` |
| No claim | Unchanged — account created |

The 409 says what to *do* without saying *who*:

```json
{"error": "domain_locked",
 "message": "Accounts for customer.com are managed by your organisation. Ask an
             administrator to invite you.",
 "contact": "it-help@customer.com"}
```

`contact` is the claim's `contact_hint` (§3.1), omitted when unset. Which
organisation holds `customer.com` is still not disclosed — the hint is an address
the holder chose to publish, not an identity this service revealed, which is the
same distinction §6.2 draws. Without a hint the message stands on its own; it is
unhelpful, but it is unhelpful in the direction that leaks nothing.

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

M2 and M3 shipped together, in DOM-4, so M3 is live before M2 has run. That is
safe because verify keeps the old query as a fallback (§4): a legacy verified
claim with no registry document still blocks a second account. Run the backfill
once the deploy is out.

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

**Release must not.** Today it does: `release_domain` normalises its path
parameter with the same `_normalize_domain` the claim route uses, blocklist
included, so a domain added to the list after it was claimed can never be released
— the `DELETE` answers 400 "cannot be claimed by an account". Releasing only ever
reduces what an account holds, so the check protects nothing there and strands a
claim, possibly a verified one, with no way out through the API. It is reachable
today only by a deploy that grows `PUBLIC_EMAIL_DOMAINS`; moving the list to config
makes it reachable by a config change, which is why the fix belongs to DOM-3.
DOM-1 pinned it as a strict `xfail`
(`test_a_domain_added_to_the_blocklist_after_it_was_claimed_can_still_be_released`),
which starts failing the moment the bug is fixed, so the fix has to remove it.

**Fixed in DOM-3.** `_normalize_domain` is now `_parse_domain` (syntax) plus the
blocklist; release uses `_parse_domain` alone, and the `xfail` is gone. The rule
that came out of it: the blocklist applies to everything that *acquires* a domain
or configures what it enforces — claim, verify and the policy `PATCH` — and to
nothing that only gives one up.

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

**Superseded by DOM-8 — see below.** The note that follows was written for DOM-6
and its field name is wrong: register.opteryx's flag is `email_confirmed`, not
`email_verified`.

**Gap found building DOM-6: nothing records whether an email is verified.**
`clients/{identity}/identities/*`, written by register.opteryx, holds `email`,
`provider`, `account_id` and `created_at` — no `email_verified`. Every address
there came from an OAuth provider at registration, so `identity_emails` counts
them all, which errs toward the lock applying. It skips any entry marked
`email_verified: false`, so the rule above starts working the day register.opteryx
records the flag. Until then "unverified emails are ignored" is not enforceable,
in either direction: a guest-allowlist exemption rests on the provider having
checked the address.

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
domain whose old TXT record is gone goes at-risk — which stops auto-join at once,
so the new owner's staff are never placed into the old owner's account — and then
lifts the lock and becomes claimable at the end of the grace period.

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
claim; hard delete for a pending one (built — §6.4). Response gains `"revoked"` alongside
the existing `"released": true`, which is kept for one release so any deployed UI
does not break.

```
POST   /v1/accounts
```
Unchanged for everyone with no locked domain, which is almost everyone. For a
locked-domain caller it either joins them to the claiming account (200, with that
account) or refuses (409 `domain_locked`, optionally carrying the claim's
`contact_hint`) — see §6.5's table. Worth calling out as a changed endpoint even
though no request field moves: a 200 where a client expected a 201, naming an
account the caller did not ask for, is the kind of thing a UI notices.

### New
```
PATCH  /v1/accounts/{account_id}/domains/{domain}
       {auto_join?, default_role?, allow_subdomains?, default_workspaces?,
        guest_allowlist?, contact_hint?}
   → 200, the updated claim. billing_admin. Audits domain.policy_changed
     with before/after. 409 if the claim is not verified — there is no point
     configuring enforcement for a claim that does not enforce.
     400 for any default_role other than "member" (§3.1).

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
   → 204                                          no claim for this domain
   → 403 email_not_verified
   → 409 already a member of a billing account
   → 409 domain_locked {contact?}  claim exists but is not joinable:
         auto_join off, or the claim is at_risk (§5). They need an invite
         from that account's admins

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

The plan starts by covering what exists, before changing it — DOM-1, now done
(§11.3).

### 11.1 Unit — `tests/test_domain_claims.py` (new)

`check_assignment`, as a pure-ish function over a seeded `FakeFirestore`. This is
the single enforcement point, so it gets the most tests, in the style of
`tests/test_idp_policy_evaluate.py` (which is the right model: table-driven over
one decision function).

- No claim → allowed. The common case, asserted first.
- Pending claim → allowed. Revoked claim → allowed. At-risk claim → **denied**,
  because the lock outlives a missing TXT record (§5). The other half of that
  split — auto-join stopping immediately — is not visible from this function and
  is asserted in §11.5 instead.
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
  the role is `member` and nothing else, even when the claim document says
  otherwise. §3.1 validates `default_role` on the way in; this asserts the
  join path does not trust it, since a document written by an older version
  of the code is exactly the case that validation cannot cover.

### 11.3 Integration — `tests/test_domains_endpoints.py` (DOM-1, done)

Today's behaviour, pinned before anything changes it: 52 cases, with
`tests/fakes.py`'s double and the monkeypatched `_lookup_txt_records` the module
was written to allow, following `tests/test_members_endpoints.py`'s shape. Eleven
tests (14 cases) moved from `tests/test_idp_policy_endpoints.py`, bodies
unchanged; 38 cases are new.

- **Every route** (list, claim, verify, release): a plain member → 403; a
  non-member → 404 with a body **identical** to an unknown account's; a pending
  billing_admin → 404. Each refusal asserted to write nothing and touch no DNS.
- **List**: each claim with its state and TXT record; another account's claims
  absent; empty account → empty list.
- **Claim**: 201 with the record; normalisation (`*.` prefix, trailing dot,
  whitespace, case); `claimed_by` recorded; re-claim idempotent with a stable token
  and verification preserved; public provider and malformed domains → 400; a
  domain another account has verified → 409, one merely claimed elsewhere → 201.
- **Verify**: record among several others → verified; missing record and DNS
  failure reported differently, each carrying the record to publish and leaving
  the claim unchanged; a token minted for another account refused; unclaimed →
  404; repeat verify does not touch DNS and keeps the original `verified_at`;
  another account verified in the meantime → 409 *before* DNS, so even a valid
  record cannot pass; a domain since added to the blocklist → 400 (§8.3).
- **Release**: claim removed; a released verified domain becomes claimable by
  another account; unclaimed → 404; **member rows untouched**; path normalised;
  and the blocklist bug in §8.3, as a strict `xfail` (since fixed by DOM-3; the
  test now passes as an ordinary one).
- **Holder lookup unavailable** → 504 on both claim and verify, nothing written.
  Failing open here is two accounts verifying one domain.
- **Audit**: claim, verify and release each emit exactly one event with `actor`,
  `account_id`, `domain` and `timestamp`; repeats and refusals emit none.

Each of the ten properties most likely to regress was checked by mutating
`domains.py` and confirming a named test failed — including applying the §8.3 fix,
which turns the `xfail` into a failure.

Then the new surface: `PATCH` policy, `affected`, grandfather, migrate, self-join,
lookup, override.

### 11.4 Integration — enforcement at each call site

One test per call site, so a removed check fails a named test:

- `create_account` by a locked-domain user, `auto_join: false` → 409, and **no
  account document written** (asserted on the store, not just the status code);
  with the claim's `contact_hint` set, it appears in the body, and with it unset
  the key is absent rather than null.
- `create_account` by a locked-domain user, `auto_join: true` → 200, joined to
  the claiming account, and **still no new account document** — the second
  trigger from §6.1, and the assertion that distinguishes "joined" from
  "created something and joined".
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
- `auto_join: false` → 409 `domain_locked`, no member row.
- No claim at all → 204, no member row. Distinct from the line above, and the
  two status codes must not collapse into each other (§6.1 step c/d).
- **Claim at risk with `auto_join: true` → 409, no member row** — auto-join is
  suspended while the lock still applies (§5). The one test that pins the split;
  if it passes while the lock test in §11.7 also passes, the asymmetry is real
  and not an accident of ordering.
- Already a member elsewhere → 409.
- Account with an IdP policy → `idp_bound` stamped.
- Age gate → `eligible_at` is `added_at + member_min_age_ms`.
- A `default_workspaces` name that does not exist → joined anyway, skipped
  workspace audited.

### 11.6 Transaction and uniqueness — DOM-4, on DOM-2's double

Route tests for DOM-4's transactional verify. The double they need is DOM-2's,
already in place (§4); the concurrent case is written with
`FakeFirestore.interleave`, following
`test_two_accounts_verifying_one_domain_at_once_produce_exactly_one_holder`.

- Two sequential verifies of one domain by different accounts → second 409.
- A simulated concurrent verify (the second transaction sees the registry
  document appear mid-flight) → one winner, one 409, and
  `verified_domains/{domain}` holds the winner.
- Registry and claim land together: a transaction aborted partway leaves neither.

**Done**, in `tests/test_domains_endpoints.py`'s DOM-4 section, through the real
route rather than a sketch — plus the stale-read case that only `create` can
stop, release freeing the registry (and never another account's), the
double-click, and the contention errors.

### 11.7 Re-verification — DOM-5

- Record present → `last_checked_at` updated, failures reset.
- DNS failure → `check_failures` incremented, status unchanged, **not** at-risk.
- Record absent → at-risk, admins notified, **the lock still applies** (asserted
  via `check_assignment` after the check runs — the behavioural assertion, not
  the field) **and auto-join is suspended** (asserted via `/self-join`
  returning 409). **Done in DOM-8:**
  `test_an_at_risk_claim_suspends_auto_join_but_keeps_the_lock` in
  `tests/test_domain_join.py` asserts both halves through behaviour. Both halves of §5's split, asserted through behaviour on
  either side rather than by reading `status`.
- Notifications fire at detection, halfway through the grace period, and at
  expiry — three sends, not one, and not three for the same stage on repeated
  runs of the job.
- At-risk past the grace period → enforcement off, registry entry deleted,
  notified.
- Record reappears inside the grace period → recovered, `at_risk_since` cleared.

**Done** in `tests/test_domain_reverification.py`, except the two behavioural
assertions, which need code that does not exist yet: the lock is asserted through
the registry document surviving `at_risk` (what DOM-7's `check_assignment` will
read), and auto-join suspension waits for DOM-8's `/self-join`. **Add both when
those land.**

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
  DOM-7  wire enforcement into the six call sites       ← behaviour change (lock)
  DOM-8  self-join + auto-join (needs DOM-7)            ← behaviour change (join)
  DOM-10 affected-users listing, grandfather, migrate
  DOM-11 platform admin override

Phase 4
  DOM-12 admin UI (separate repo)
  DOM-13 docs: api-v2.md, implementation-tickets.md, operator runbook,
         and what domain locking does NOT cover
  DOM-9  opteryx_access: should cross-org workspace grants be permitted?
         (separate repo, not a prerequisite for anything above)
```

---

**DOM-1 — Tests for the existing domain routes. Done.**
`tests/test_domains_endpoints.py`, per §11.3. No production code. The existing
domain tests moved out of `tests/test_idp_policy_endpoints.py` into it, and the
gaps were filled. It found one bug, recorded in §8.3 and assigned to DOM-3, and
pinned it as a strict `xfail` rather than as correct behaviour.

**DOM-2 — Transactions in the test double. Done.** `FakeFirestore.transaction()`
driven by the real decorator, `create()` on references, batches and transactions,
and `FakeFirestore.interleave` for staging a race. No production code.

The double also became stricter in ways that apply to every existing test, and the
suite passed unchanged under all of them: every commit — single write, batch or
transaction — is all-or-nothing; `update` of a missing document raises the real
`NotFound` rather than `KeyError`; a snapshot can no longer be used to edit the
store; and write preconditions, field-list merges and transactional queries raise
`NotImplementedError` instead of being approximated. The parity test now holds 18
of the double's methods to the real client's signatures, not just the factory's.

**DOM-3 — Claim schema and policy.** `status` (dual-written with `verified`),
`auto_join`, `default_role` (validated to `member` only, §3.1),
`allow_subdomains`, `default_workspaces`, `guest_allowlist`, `contact_hint`,
re-verification fields. `PATCH .../domains/{domain}`.
`scripts/backfill_domain_claims.py`. `domain.policy_changed` audit. Blocklist moved
to config with the in-code floor — **and taken off the release path** (§8.3), in
the same change, since config is what makes that bug reachable; remove the strict
`xfail` DOM-1 left on it. Nothing reads the policy yet. Migration M1.

**Done**, except running the backfill. What was decided while building it, where
this document had not:

- **`PATCH` accepts `verified` and `at_risk` claims** — the two that enforce —
  and answers 409 `claim_not_verified` (with the current `status`) for `pending`
  and `revoked`. It applies the blocklist; release does not (§8.3).
- **Body:** unknown fields are a 422 and booleans are strict, so a misspelt
  field or `"auto_join": "false"` cannot quietly do the opposite of what was
  meant. Every field but `contact_hint` refuses `null`; `contact_hint` takes
  `null` or `""` to clear. One bad field refuses the whole PATCH.
- **`default_workspaces`** are checked with `workspace_policy_pattern`, the rule
  workspace creation uses, de-duplicated, at most 20. **Not** checked: that the
  workspace exists or belongs to this account. DOM-8 must check ownership at
  grant time — a claim naming another account's workspace must grant nothing.
- **`guest_allowlist`** entries are trimmed, lowercased and plus-stripped,
  de-duplicated, at most 500, and must be in the claimed domain or a subdomain of
  it (whatever `allow_subdomains` says, so flipping it never invalidates the
  list). The normaliser is a local stand-in: **DOM-6's `normalize_email` must
  replace it**, not sit beside it.
- **`contact_hint`** may be any address, in or out of the domain.
- **Audit:** one `domain.policy_changed` per PATCH that changes something,
  carrying `before` and `after` for exactly the fields that changed. A PATCH
  that changes nothing writes nothing and audits nothing.
- **Verify** also sets `last_checked_at` and `check_failures: 0` — the first
  check DOM-5 counts from.
- **Reading an old claim** derives `status` from `verified` (`claim_status`) and
  shows absent fields at their defaults, so the API answers in one shape before
  and after the backfill, and a read never writes.
- **Blocklist config** `PUBLIC_EMAIL_DOMAINS` is a comma-separated string or a
  list. Entries are normalised; ones that are not domains are dropped. It only
  ever adds to the in-code set.
- **`scripts/backfill_domain_claims.py`** is a dry run unless `--apply`, reads
  the `clients` database unless told otherwise (never the stale `(default)`),
  adds only missing fields, and reports — without fixing — a `status`
  contradicting `verified`, a `domain` field that is not the document ID, and a
  domain verified by more than one account. Any of those exits 1.

**To finish M1:** deploy, then run the backfill dry, read its report, and run it
with `--apply`. A "SEVERAL VERIFIED" line in that report is the §4 race having
already happened, and blocks M2.

**DOM-4 — Registry and transactional verify.** `verified_domains/{domain}`,
`verify_domain` moved to the §4 transaction, `_find_verified_holder` demoted to
reconciliation, backfill extended to populate the registry (and to refuse a
pre-existing duplicate). Migrations M2–M3. Needs DOM-2 to be testable.

**Done**, except running the backfill. What was decided while building it:

- **The registry is in `clients`**, not `(default)` (§3.2).
- **The old query stays as a fallback** on claim and verify until M2 has run
  clean (§4, §7).
- **Verify's transaction** reads the registry and the claim, refuses if another
  account holds the domain, `create`s the registry document and updates the
  claim. A claim already verified by the time the transaction reads it — a
  double-click — writes and audits nothing more. A claim released mid-flight is a
  404 and leaves no registry document.
- **Errors.** `AlreadyExists` at commit (a stale read) is re-checked: another
  holder is the usual 409, anything else 503 `contended`. Retries running out is
  503 `contended`. Any other `ValueError` is let through as the bug it is.
- **Release is transactional too.** It deletes the registry document with the
  claim when this account holds it, and never when another account does, so
  releasing a *pending* claim cannot free someone else's domain. A registry
  document of this account's with no claim behind it is released as well;
  otherwise it would be a lock with no way out (§8.3's reasoning).
- **Backfill (M2)** registers every domain exactly one account holds as
  `verified` or `at_risk`, with `create()`. It registers nothing for a domain
  held twice, or one whose claim is reported as STATUS DISAGREES or ID MISMATCH,
  and it reports, without changing, a registry document naming a different
  account (REGISTRY DISAGREES) or backed by no enforcing claim (REGISTRY
  ORPHANED). Any of those exits 1.

**Done after DOM-6, unticketed:** §6.4 and §10's change of `DELETE` from a hard
delete to a *revoke* for enforcing claims. See §6.4's "As built" table.

**DOM-5 — Re-verification.** The scheduled check, `at_risk`/grace/disable
transitions, the lock-keeps/auto-join-suspends split (§5), admin notifications via
`app/notifications.py` at detection, halfway and expiry, and four new audit events.
Independent of enforcement — useful on its own, since it is what makes an abandoned
claim lapse. The split itself only becomes observable once DOM-7 and DOM-8 land;
until then it is a `status` transition with nothing reading it, which is why this
ticket can ship early and out of order.

**Done** — see "As built" in §5. Corrections and open ends:

- **Three audit events, not four:** `domain.at_risk`, `domain.recovered`,
  `domain.enforcement_disabled` (§3.4 lists exactly those three for this). DNS
  failures and divergences are logged, not audited: they change nothing.
- **Scheduled through xb500** (set up 2026-12-12). Cloud Scheduler job
  `domain-reverification` (us-east1, `30 4 * * *` UTC) calls xb500's
  `GET /housekeeping/reverify_domains`, which POSTs the trigger with a Google ID
  token for `https://control.opteryx.app/v1/internal/domains/reverify`. A failed
  run is a 500 and a catalog alert (`domain-reverification`).
  `DOMAIN_REVERIFY_CALLER_SUBS` in the `config/mabeldev` document holds xb500's
  account's unique id. **That account is the project's default compute account,
  which ten other Cloud Run services share** - not the dedicated account this
  note first asked for. Accepted because a stray call can do nothing a
  scheduled one would not: claims are re-checked at most once per interval, and
  a lock is only lifted after the record has been missing for the whole grace
  period. The customer-SQL worker (`jobs`) runs as its own account, so it is
  not among them. Giving xb500 an account of its own would narrow this.
- **Re-verifying an `at_risk` claim by hand did not recover it** — the verify
  route returned early for any claim with `verified: true`. Fixed with DOM-12:
  see its "Done" note.
- **No notice on recovery.** §5 asks for three; a fourth saying "fixed" would be
  kind, and is not built.

**DOM-6 — The enforcement service.** `app/domain_claims.py`:
`AssignmentDecision`, `DomainDenialReason`, `check_assignment`, `normalize_email`,
`normalize_domain`, `identity_emails`. Fully unit-tested (§11.1–11.2), **called
from nowhere**. The whole point of shipping it alone is that a pure function with
no call sites is reviewable on its merits and risk-free to land.

**Done**, in `app/domain_claims.py` with `tests/test_domain_claims.py`. What was
decided while building it, where §6.5 had not:

- **The registry decides; the claim supplies the policy.** One read of
  `verified_domains/{domain}` answers "locked, and to whom"; the holder's claim is
  then read for `allow_subdomains`, `guest_allowlist` and `contact_hint`. A
  registry entry with no enforcing claim behind it still locks (fail closed); one
  naming no account is `CLAIM_UNAVAILABLE`. The legacy collection-group query is
  **not** consulted — which is exactly why M4 must follow M2 (§7): before M2, a
  verified domain with no registry entry is not locked.
- **Signature:** `check_assignment(db, emails, target_account_id, *,
  existing_member, override, now)`. `emails` is every address (§8.5), not one.
  `target_workspace` is dropped — nothing in the decision used it; DOM-7 passes
  the genesis workspace's billing account as the target.
  `check_identity_assignment(db, identity, …)` reads the emails itself and turns
  an unreadable list into `CLAIM_UNAVAILABLE` rather than "no email".
- **Order with several addresses:** each locked address is found
  (most specific first); one on its claim's guest list is exempt. Locked to two
  accounts → `CONFLICTING_CLAIMS` even when the target is one of them, unless a
  valid override (target matches, not expired) resolves it. Otherwise holder →
  allow, override → allow, else `DOMAIN_LOCKED`.
- **Depth:** the walk reads at most five levels. An address deeper than that is
  refused (`EMAIL_UNUSABLE`) rather than walked part-way, which would leave the
  parent claim unread and make a long address a way round the lock.
- **Blocklist** is checked at every level walked and on the address's own domain.
- **Fail closed** on no email, any unparseable email, and any read failure.
- **Normalisation** is IDNA2008 with UTS #46 (the `idna` package, now pinned) and
  NFKC on the whole address. The PATCH route's guest-list normaliser now uses
  `normalize_email`, as DOM-3 promised.
- **`denial_body`** gives the §6.5 error body: the domain and the holder's
  published `contact_hint`, never the holding account. **`audit_assignment`**
  emits `domain.assignment_blocked` for every denial (with the holder, which the
  audit stream may see) and `domain.override_used` for an override. A guest-list
  allow is not audited: the address got onto the list through an audited
  `domain.policy_changed`, and each use is the ordinary case.
- **Shared primitives moved** — domain syntax, blocklist, claim statuses and
  defaults, registry name — from `app/routes/v1/domains.py` into
  `app/domain_claims.py`, so DOM-8's routes can import the enforcement without a
  cycle. `domains.py` re-exports the old names.
- `new_domain_join_member_doc` (§11.2) is DOM-8's, not built here.

**DOM-7 — Enforcement on.** The six call sites, `domain.assignment_blocked`, the
structured error bodies including `contact_hint`, §11.4's tests, and the invariant
test in §11.8. Migration M4.

**DOM-7 refuses; it does not join.** A locked-domain user hits 409 at
`create_account` here even when the claim has `auto_join: true` — the join arrives
with DOM-8, which owns the join helper. That makes this ticket the one
behaviour-changing deploy for the *lock*, and DOM-8 the one for *placement*, each
revertable on its own. The order is the safe one: refusing is the conservative
state, so a DOM-7 that ships without DOM-8 is merely strict, never wrong.

**Before deploying M4, count the verified claims in production.** That number is
this ticket's blast radius, and it is not visible from the repository. If it is
zero, M4 is inert on day one and the first real exercise of the lock is a new
claim. If it is not, each existing claim needs an owner who knows enforcement is
about to start applying to it.

**Done.** What was decided while building it:

- **One route-side helper**, `app/routes/v1/domain_lock.py:require_assignment_allowed`,
  so the call sites cannot drift on which emails count, what is audited and which
  status a denial gets: the identity's recorded emails plus any the site knows
  (the invite's typed address; the caller's token `email` unless
  `email_verified` is false); `audit_assignment`; `CLAIM_UNAVAILABLE` → 504,
  every other denial → 409 with `denial_body`. Invites and genesis use
  third-person wording ("its administrators must invite this person").
- **`create_account`** checks before either write, against the new account's
  id — which holds nothing, so the question is "is this person locked anywhere".
  `auto_join: true` is still a 409 until DOM-8.
- **`invite_member`** checks before the membership-elsewhere 409s, passing the
  existing row only when it is on this same account. No invite email is sent on a
  refusal. **`accept_invite`** checks after the expiry check, before the race
  guard, passing the pending row (so a DOM-10 `domain_exempt` on it is honoured).
- **Genesis grantees are checked in `create_workspace`, not in
  `create_genesis_policies`.** The latter's 409 already means "an earlier attempt
  made these grants", which `create_workspace` reads as an idempotent retry — a
  lock refusal raised there would be mistaken for success. Checking first also
  means nothing is written that needs rolling back. A grantee who is already an
  *active* member of the billing account is not asked (not a new assignment); a
  pending invitee is; the wildcard is not. A test pins that genesis is reachable
  only through `create_workspace`.
- **§11.8's invariant** lives in `tests/test_domain_lock_call_sites.py`, not
  `test_authorization_invariants.py`: an AST scan of `app/routes` for every
  function that builds a person's member doc, flips a row to `active`, or calls
  the genesis bootstrap, asserting the set is exactly the four call sites and
  each calls the lock. A fifth writer fails it.
- **Service-account creation** is asserted unaffected.

**Blast radius beyond the claims — check before deploying.** The lock fails
closed on a person with *no recorded email*: they could not create an account,
accept an invite, or be a genesis grantee outside their own account. Three
existing tests failed for exactly this reason. Whether any real person has no
`clients/{id}/identities` email is not visible from here.
`scripts/domain_lock_preflight.py` (read-only, `clients` database) reports it,
along with the enforcing claims, any not yet in the registry (exits 1: run M2
first), pending invites whose accept will now fail, and active members whose
domain is locked to another account (unaffected by M4, but DOM-10's population).

**Production, 2026-12-12, before pushing:** the M1/M2 backfill dry run found no
domain claims, so there was nothing to apply; the preflight reported 0 enforcing
claims, 0 unregistered, 0 pending invites that would fail, and 0 of the 2 people
holding a membership without an email. The first run counted 115 "people" with
no email — every document in `clients` — but they were 106 reserved-name
placeholders (only `status`) and 17 machine or OAuth clients. The script now counts
only identities holding a person's member row. An end-to-end check (verify a
throwaway domain from one account, invite an address on it from another, expect
409) has not been done.

**DOM-8 — Auto-join.** `POST /v1/domains/self-join`,
`new_domain_join_member_doc`, default-workspace grants, `idp_bound` propagation,
age-gate stamping, `GET /v1/domains/lookup`, `domain.auto_joined`, and the
conversion of DOM-7's `create_account` refusal into a join where `auto_join` is on
(§6.1's second trigger). §11.5's tests. The second behaviour-changing deploy, and
the one that makes the feature's headline behaviour real.

**Done.** In `app/routes/v1/domain_join.py`, with `tests/test_domain_join.py`.
What changed from the design, and what was decided:

- **The token carries no email.** authenticate.opteryx's `create_access_token`
  mints `sub`, scopes, billing fields and policies — no `email`, no
  `email_verified` — so §6.1 step (a) as written would refuse everyone. **The
  proof of an address is register.opteryx's `email_confirmed: true`** on the
  identity record, set only by its confirm-email link
  (`domain_claims.confirmed_identity_emails`; a missing flag is not a
  confirmation). The confirmed address must be one the deciding lock covers — its
  domain, or a subdomain under `allow_subdomains`; confirming a different domain,
  even one the same account holds, proves nothing. Unconfirmed → **403
  `email_not_confirmed`**, audited as `domain.assignment_blocked`. In production
  on 2026-12-12 **no identity had been confirmed**, so nobody auto-joins until the
  web UI prompts for the confirm-email link. Recording the provider's own
  verified flag at sign-in (authenticate.opteryx) would be a second source of
  proof; not done.
- **The lock and the join read different things, deliberately.** The lock counts
  every recorded address, confirmed or not (counting more only ever refuses
  more); the join needs a confirmed one. DOM-6's skip of `email_verified: false`
  is gone — that field never existed. §8.5's "unverified emails are ignored in
  both directions" therefore holds for the join only.
- **One join, two triggers.** `try_domain_join` is called by
  `POST /v1/domains/self-join` (200 / 204 / 403 / 409) and by `create_account`,
  which returns **200 with the holding account** instead of creating one.
  Not joinable — `at_risk`, `auto_join` off, a `default_role` other than
  `member`, or the holding account gone — is the lock's 409 `domain_locked`. A
  guest-listed person is not auto-joined (204). Already a member anywhere → 409;
  the member row is written with `create`, so a racing write is never
  overwritten.
- **The row:** `new_domain_join_member_doc` — active, `role: member` always,
  `invited_by: "domain:{domain}"`, no invite expiry, age gate stamped from the
  account's `member_min_age_ms`. `idp_bound` stamped if the account has an IdP
  policy, as `accept_invite` does.
- **Default workspaces are granted `reader`** over the whole workspace — the
  design named no role, and the least one is the one `default_role: member`'s
  argument (§3.1) points to. Only a workspace whose namespace is billed to the
  holding account, not reserved and not soft-deleted; anything else is skipped
  and audited as `domain.workspace_skipped` with a reason, and the join stands.
  Grants are written after the member row and are best-effort.
- **`GET /v1/domains/lookup?email=`** returns `{locked, auto_join, same_account}`,
  booleans only; `auto_join` is false while at risk; a guest is not locked;
  rate-limited per identity in-process (30/min, like the connection-test cap).
- **Audit:** `domain.auto_joined` (with the workspaces granted),
  `domain.workspace_skipped`, and `policy.created` for each grant.
- §11.8's structural invariant now expects `domain_join.py:try_domain_join` as a
  fifth person-membership writer, and it calls the lock.

**DOM-9 — Should cross-organisation workspace grants be permitted at all?**
(opteryx_access, separate repo.) Reframed from "block foreign GRANT of a
locked-domain user": per §1.1(e), a foreign grant is a deliberate act by the
workspace's own owners, it already works that way for every identity today, and
domain locking neither creates nor worsens it. The question that actually wants an
answer is the general one, in `opteryx_access`'s terms and on its own timetable —
not a patch bolted onto this design. Filed here so the reframing is recorded and
the question is not lost; **not a prerequisite for anything above.**

**DOM-10 — Affected users.** The listing, `migratable`/`blockers`, grandfather
(`domain_exempt`), migrate, and the four §6.3 constraints. Admin-facing and
operationally the most delicate ticket here — it moves people between accounts —
which is why it is last among the user-visible ones and strictly after the lock
itself works.

**Done.** In `app/routes/v1/domain_affected.py`, with
`tests/test_domain_affected.py`. What was decided where §6.3 was silent:

- **Who is affected:** a person (never a service account) with an active or
  pending membership of another account and a recorded address the claim covers
  (its domain, or a subdomain under `allow_subdomains`) that is not on the guest
  list. Every recorded address counts, as for the lock. Only for an enforcing
  claim; otherwise 409 `claim_not_verified`.
- **Migrating needs a confirmed address in the domain** — the proof auto-join
  needs (DOM-8). Otherwise an admin could pull a stranger into their account on
  an address the stranger never proved. A third blocker beside §6.3's two:
  `email_not_confirmed`, `sole_billing_admin` (a pending admin does not count as
  another), `service_account_contact`. Grandfathering needs none of them.
- **Grandfather** writes `domain_exempt` (with `_by`, `_at`, `_domain`) on the
  existing row. It only changes an outcome for a *pending* invite — the lock
  never re-checks an active row — so on an active row it records the decision.
- **Migrate** deletes the old row and creates the new one in one transaction,
  which re-reads the old row and writes nothing if it changed. The new row is
  `new_domain_join_member_doc` plus `migrated_from`: role `member` whatever they
  were (a body `role` of anything else is 400), age gate stamped. `idp_bound`
  follows them: set for the new account if it has a policy, cleared if not. The
  claim's default workspaces are granted `reader`, as for a join. It calls the
  lock, so conflicting claims refuse it; §11.8's invariant counts it.
- **Nothing else moves.** The old account, its workspaces and **any grants the
  person holds in those workspaces** stay as they are — as `remove_member` leaves
  them. A person who is the last one in their account is reported with
  `leaves_account_empty` and that account's workspaces, so the admin sees what
  they would orphan.
- **Disclosure:** the listing gives the claiming account's admins the other
  account's id and name for each person — as §10 specifies. It is the one place
  this design shows one organisation another's identity, justified by the domain
  being proven theirs; worth knowing before DOM-12 puts it on a screen.
- **`verify`** now returns `affected_users: {count, sample}` (identity and email
  of up to five), or `null` if it could not be read; it never fails a
  verification.
- The listing scans every member row. Fine at today's size; the first thing to
  index if it is not.

**DOM-11 — Platform override.** `POST /v1/admin/domains/{domain}/override`,
`domain_overrides/{id}` with a TTL, required reason, a platform-admin gate (not `require_notification_token`),
`domain.override_used` at grant and at use.

**Deferred (2026-12-12).** Complexity for cases that are rare and unlikely ever
to arise: an address in two organisations' verified domains, a disputed or
acquired domain, a one-off exception neither customer will grant. Not worth a
new platform-admin credential — the one real cost, since this service has no such
gate and must not reuse the notification token — until one actually happens.
Until then the answer to "the lock is wrong for this person" is a claim change by
a customer: the holder adds them to `guest_allowlist`, grandfathers them (DOM-10),
or revokes the claim. `check_assignment` keeps its `override` parameter and its
tests (DOM-6), so building this later is the route, the `domain_overrides`
documents and loading them at the call sites, none of which pass one today.

**DOM-12 — Admin UI** (web repo). Claim, show the TXT record, verify, policy
editor, at-risk banner, affected-users review screen.

**Done.** A Domains section on web.opteryx's `studio/billing.html`, inside the
billing-admin-only block, drawn by `static/js/billing-domains.js` with the calls
in `billing-client.js`; `tests/billing-domains.test.mjs`; `?dev=1` fixtures for
every state (`&devDomainsMode=dns-missing` / `dns-down` for a failing check).

- **One card per claim.** Pending and lapsed claims show the TXT record with copy
  buttons and Check DNS. Verified and at-risk claims show their policy as
  sentences, with Edit policy, People elsewhere and Release (which asks for the
  domain to be typed). A lapsed claim says whether it lapsed (`revoked_by` is the
  scheduler) or someone released it.
- **§13 decision 3's prompt.** The verification that turns a claim on asks,
  there and then, whether new sign-ups should auto-join, and reports
  `affected_users` with a link to review them. Nothing is turned on unasked.
- **At-risk banner** names the date the record went missing and `grace_ends_at`.
  Two server changes in this repo make it honest:
  - `verify` on an `at_risk` claim now checks DNS and, if the record is back,
    recovers it at once: the scheduler's own `plan_transition` and `_apply`
    (written only if the claim is still at risk), audited `domain.recovered`
    with the admin as actor. A record still missing is the usual 400 and writes
    nothing — only a scheduled run that resolved the name moves a grace period
    on, so a button cannot start, extend or end one.
  - Claims carry `grace_ends_at` (`at_risk_since` + the grace period; `null`
    unless at risk): the earliest a scheduled check can revoke it.
- **Policy editor** sends only the fields changed, so a save neither audits
  untouched fields nor puts back a value someone else changed meanwhile.
  Default workspaces are chosen from this account's own (the only ones DOM-8
  grants); a stored name the account no longer has stays visible and ticked.
  The role is shown, not offered.
- **People elsewhere** lists each person with their account, role and any
  blocker in words; Move is disabled with the reason, and its confirm says the
  person's access in the old account's workspaces is left as it is, and names
  the workspaces left with nobody if they are the last person there.
- `billing-client.js`'s `errorMessage` read an `{error, message}` detail as
  "[object Object]" — every domain and lock refusal. Fixed for the whole page.

**Confirming an address, and joining** (built after DOM-12; it was the gap
between this design and anyone actually auto-joining). Joining needs
`email_confirmed: true`, and nothing could set it: register.opteryx sent no
confirmation, its link pointed at a page the web app did not have, and nothing
told the web app a user's address. Now, across three repos:

- **control:** `GET /v1/domains/me` - where the caller stands: `state`
  (`unmanaged`, `invite_only`, `confirm_email`, `joinable`,
  `conflicting_claims`, `email_unusable`), the managed `domain`, for
  `confirm_email` the `email` to confirm (one of the caller's own unconfirmed
  addresses in that domain), the claim's `contact`, and `member` /
  `same_account`. About the caller only, and like `lookup` it never names the
  holding account. Its joinability test is self-join's, so the two agree.
- **register:** `POST /v1/confirm-email/me`, signed in. It mails a link only to
  the caller's own unconfirmed addresses - the address comes from their
  identity records, never from the request (`{"email"}` only narrows) - at most
  once a minute. The email now names the Opteryx account it confirms for:
  confirming is what lets an organisation take an account in, so someone who
  does not recognise the account should know not to click.
- **web:** `/confirm-email` lands the link and confirms on a click, not on
  load, so a mail scanner opening the link cannot spend the token; the token
  is kept out of the referrer and the address bar. Billing's no-account screen
  shows, from `/v1/domains/me`: "join your organisation" (self-join), "confirm
  this address first" (sends the email, then "I've confirmed it" re-checks),
  or "ask its administrators for an invite" with the contact - and withdraws
  "Create billing account" in each, since creating one would be refused.

Still open:
- The prompt is on the Billing page only. Someone who never opens Billing is
  never asked; a nudge elsewhere in Studio would reach them.
- register's older `POST /v1/confirm-email` takes any address, unauthenticated,
  and mails every identity holding it. Nothing in the web app calls it now; it
  is worth retiring, since a confirmation now carries weight.

**DOM-13 — Docs.** api-v2.md's Data model and Endpoints sections,
implementation-tickets.md, and an operator runbook: how to resolve a disputed
domain, how to use an override, what an at-risk claim means (and why auto-join
stops while the lock does not).

Also, and not optionally: **state in the customer-facing documentation what domain
locking does not cover.** It locks billing-account membership. It does not prevent
another organisation from granting a locked user access to one of its workspaces
(§1.1(e), DOM-9). Selling it as "cannot be added to any other workspace" would be a
promise the implementation does not keep, and the fix is accurate words rather than
more code.


**Done** (2026-12-13).
- **Customers** (docs.opteryx, *Accounts & Access*): *Managed email domains*
  (the concept, and first, what it does not cover), *Managing your email
  domain* (the admin guide, DNS providers included) and *Joining your
  organisation* (what a person in the domain sees, message by message).
- **API reference:** public descriptions for all ten domain routes, and for
  create account / invite / accept where the lock changes their answers, in
  `app/routes/v1/domain_docs.py`; `tests/test_domain_docs.py` ties their
  limits, states and codes to the code. The routes' own docstrings stay
  internal. The stale "nothing reads this policy yet" notes are corrected.
- **Operators:** [../runbooks/domain-locking.md](../runbooks/domain-locking.md):
  at risk, disputes (DNS decides; the support revocation if it can't wait),
  conflicting claims, auto-join diagnosis, the scheduler, audit events.
  Overrides are not covered: DOM-11 is deferred.
- **api-v2.md** has the domain data model and endpoints;
  **implementation-tickets.md** indexes the DOM tickets.
- The at-risk notifications pointed at Settings, which has no Domains
  section; they now open Billing.
- **Found while fact-checking the docs: a deleted record never put a claim at
  risk.** `_lookup_txt_records` let dnspython's NXDOMAIN / NoAnswer escape,
  and the re-check counts any exception as a failed lookup, which by design
  changes nothing. Deleting the record - the ordinary way to lose it, and the
  dispute procedure - left the claim verified for ever. Both are now answers
  (`[]`, so ABSENT); only timeouts, SERVFAIL and the like still raise. The
  verify route now says `record_not_found` for them, which is what they are.
---
- **Three more from the same check (2026-12-13):**
  - *A pending invite left people stuck.* `GET /v1/accounts` lists active
    rows only and the web app had no accept screen - the invite email linked
    to `/accounts/{id}/accept-invite`, which never existed - yet the pending
    row refused self-join and create-account. `GET /v1/invitations/me` now
    returns it (with the lock's answer for accepting, read-only); Billing
    shows Accept / Decline, and the email links to Billing. The invitee also
    gets a Studio notification (`billing.invited`, expiring with the invite,
    dismissed on accept, decline or withdrawal).
  - *A Lapsed domain could not leave the list.* `DELETE …?clear=true` now
    deletes a revoked claim (`domain.cleared`). A plain DELETE on a revoked
    claim stays a no-op, so a removal that races the re-check never erases
    the Lapsed record.
  - *"Already verified by another account"* is now `{error:
    domain_held_by_another_account, message}`, the code the Billing page
    already worded.

## 13. Decisions

The six questions this document opened with, resolved in review on 2026-12-10.
Recorded rather than deleted: the alternative in each case is defensible, and a
future reader asking "why is it like this" deserves the argument rather than the
conclusion alone.

**1. Auto-join fires at first sign-in, and again at account creation.**
`POST /v1/domains/self-join` on the user's own JWT (§6.1), *plus*
`POST /v1/accounts` performing the join rather than refusing when `auto_join` is
on. The second trigger is what makes this safe to rely on — self-join alone rests
on the web UI remembering to call it, and a silently-never-happening auto-join
surfaces nowhere.

Rejected: register.opteryx calling in at confirm-email time (inverts a dependency
api-v2.md states outright, and needs a service credential where the one existing
integration deliberately forwards the caller's JWT); membership writes at token
mint (hot path, wrong service).

**2. An at-risk claim keeps the lock and suspends auto-join** (§5). Fourteen days
of grace, config, with notifications at detection, halfway and expiry. The two
switches fail in opposite directions when a domain changes hands: a stale lock
inconveniences an admin, while a stale auto-join puts one organisation's new hires
inside another's billing account. The grace period protects the common case — a DNS
migration, not an acquisition — without carrying the one consequence that would
actually leak.

**3. `auto_join` defaults off** (§2). Verifying a domain is an act of *blocking* —
that is the motivation in `domains.py`'s own module docstring — and it must not
silently start acquiring members with billing attribution and workspace grants
attached. The answer to "a safe default means nobody turns it on" is the admin UI
asking at the verification success screen (DOM-12): safe default in the document,
prompted default in the workflow.

**4. `default_role` accepts `member` only** (§3.1). Not the full `VALID_ROLES`
set. A claim is a standing rule applied to people nobody vetted individually, and
billing_admin carries the payment method, the invoices and the member list;
automatic promotion by email suffix is privilege escalation by sign-up. Validated
at the `PATCH` route and again at the join path, since a document written by older
code is the case validation cannot reach.

**5. The 409 at `create_account` gets a softer landing, not a weaker one** (§6.5).
Where `auto_join` is on there is no refusal at all. Where it is off, the body
carries the claim's optional `contact_hint` — an address the holding organisation
chose to publish. Which organisation holds the domain is still never disclosed;
the hint is theirs to offer, not ours to reveal.

**6. DOM-9's gap is accepted, and the ticket is reframed** (§1.1(e)). A foreign
workspace grant is a deliberate act by that workspace's owners, it works that way
today for every identity, and domain locking neither creates nor worsens it. The
question worth answering is the general one — should cross-organisation workspace
grants be permitted at all — and it belongs in `opteryx_access`, on its own
timetable. DOM-13 carries the limitation into customer-facing documentation so the
feature is not described as covering more than it does.

### Still open, and not blocking

- **How many verified domain claims exist in production?** Not visible from the
  repository, and it is migration M4's blast radius. Answer before deploying
  DOM-7, not before starting it.
- **DOM-9 itself**, as reframed above — a product question, deliberately parked.
- **Mixed-script and confusable domains** (§8.1) remain unaddressed, by decision
  rather than oversight: the TXT record still proves control of whatever was
  registered, so a lookalike is locked to whoever owns it, which is correct as far
  as it goes.

Note that none of the six gated **DOM-1** (tests for the routes as they stand) or
**DOM-2** (transaction support in the Firestore double). Both were test-only and
unblocked before this review, and both are now done.
