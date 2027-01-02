# billing.opteryx API v2 — design

Status: **design only, not implemented**. Captures the shape agreed in discussion
before any route/schema code is written.

## Scope

This rewrite makes the billing account a real, owned entity (`billing_accounts`
in Firestore) instead of a free-text field cached on the user record
(today: `authenticate.opteryx` `core.py:265,346`). It also folds workspace
lifecycle into this API, since workspace deletion authority is now derived
from billing account membership.

Four resources: **accounts**, **payment methods & payments**, **members**,
**workspaces**. Plus a cross-cutting **soft-delete/lock** mechanism that
starts on workspaces and is meant to extend to collections and datasets in
`opteryx-catalog` (that part is a coordination point with that repo,
not something this service owns outright — see [Open items](#open-items)).

## Data model (Firestore)

### `billing_accounts/{account_id}`

```
{
  name: string,
  tax_id: string | null,
  address: {...} | null,
  status: "active" | "deactivated",        # soft-delete, see below
  plan: "free" | "prepaid" | "payg" | "house",   # intent; see Plans below —
                                            # what's *enforced* is derived
  member_min_age_ms: 86400000,             # current default gate (24h); see below
  stripe_customer_id: string | null,
  stripe_mode: "test" | absent,        // absent is live; set by hand, never by a route
  created_at: timestamp,
  deactivated_at: timestamp | null,
}
```

`status: "deactivated"` is set by `DELETE /v1/accounts/{id}`. Deactivation is
**blocked** (409) while any workspace document still has `billing_account ==
account_id` — a billing account never needs a workspace to be valid, but a
workspace always needs a live account. Once deactivation is allowed to
proceed, every member subdocument is deleted as part of the same operation
(see cascade below) — there's no "deactivated but still has members" state.

### `billing_accounts/{account_id}/members/{identity}`

A user belongs to **at most one** billing account, enforced across the whole
`members` collection group (Firestore collection-group query on `identity`,
`status in [pending, active]`), not just within one account.

```
{
  role: "billing_admin" | "member",
  status: "pending" | "active",            # pending until invite accepted
  invited_by: string,
  invited_at: timestamp,
  invite_expires_at: timestamp,            # invited_at + 7d — pending doc is
                                            # dead past this, see Members below
  min_age_ms: 86400000,                    # snapshot of account.member_min_age_ms
                                            # AT THE TIME accept() runs —
                                            # never recomputed against a later
                                            # account-level change
  added_at: timestamp | null,              # set at accept(), not invite
  eligible_at: timestamp | null,           # added_at + min_age_ms, precomputed
                                            # so nothing has to redo the math
}
```

Changing `billing_accounts/{id}.member_min_age_ms` only affects members who
accept *after* the change — existing members keep the `min_age_ms`/
`eligible_at` baked into their own doc at accept time.

Since membership is exclusive, `POST /members` (invite) and `.../accept`
both need to check the collection group for an existing active/pending row
for that identity — invite fails if the invitee is already on another
account; accept fails (409) if they somehow acquired one between invite and
accept (race, not expected to be common).

### `billing_accounts/{account_id}/members/{identity}` — service accounts

A service account holds a member row like a person, because that row is what
puts its usage on a bill. Three fields say it is not a person:

- **`role: "service_account"`** — outside the `{billing_admin, member}` set
  the invite and role-change routes accept. It can never be promoted, and
  `PATCH /members/{identity}` refuses it (409) precisely because `role` is
  what every check reads to decide this is not a person.
- **`status: "active"` with no invite.** `invite_expires_at` is null — there
  is nobody to accept anything. Same as the genesis member row.
- **No age gate.** `eligible_at == added_at`, `min_age_ms: 0`. The gate is a
  fraud control on people, and the person who created this one has already
  served it on an account that has already served it. Gating again would only
  mean a new service account mysteriously cannot work for its first day.

**An active member row is not permission to read the account.** Every
"any active member" check (`accounts`, `members`, `payment-methods`,
`workspaces`, and the direct member-row walk in `GET /v1/accounts`) calls
`member_is_person()` and refuses these rows — otherwise attaching a machine to
a bill would hand it the account's invoices, members and card. `DELETE
/v1/accounts/{id}/members/{identity}` also refuses them (409): its
self-removal branch deliberately skips the billing_admin check, which would
otherwise be a service account's way to detach itself from the bill it is
running up. They are also filtered out of `GET /members`, which offers two
actions that both refuse them.

### `billing_accounts/{account_id}.payment_method`

One payment method at a time, so this is a single embedded field on the
account doc, not a subcollection — there's nothing to default *between*.

```
payment_method: {
  stripe_payment_method_id: string,   # from Stripe.js/Elements token — no raw
                                       # card data ever transits this service
  brand: string,                      # display only, e.g. "visa"
  last4: string,
  added_at: timestamp,
} | null
```

`POST /v1/accounts/{id}/payment-methods` **replaces** whatever's there —
detaches the old Stripe payment method, then writes the new one. No separate
"set default" endpoint needed.

### `billing_accounts/{account_id}/domains/{domain}` and `verified_domains/{domain}`

Managed email domains ([domain-locking.md](domain-locking.md)). A claim lives
under the account; the registry document, keyed by domain, exists exactly
while one account's claim enforces and names that account. The registry is
what makes membership exclusive *by domain* as well as by identity: an address
in a registered domain can only be added to the account it names.

```
{                                          # billing_accounts/{id}/domains/{domain}
  status: "pending" | "verified" | "at_risk" | "revoked",
  verified: bool,                          # legacy mirror of status
  claimed_at, claimed_by, verified_at,
  auto_join: bool,                         # default false
  default_role: "member",                  # the only value allowed
  allow_subdomains: bool,                  # default false
  default_workspaces: [string],            # <= 20, granted reader on auto-join
  guest_allowlist: [string],               # <= 500 normalised addresses, exempt
  contact_hint: string | null,
  last_checked_at, check_failures,         # daily DNS re-check
  at_risk_since, at_risk_notices: [stage],
  revoked_at, revoked_by,                  # "system:domain-reverification" if lapsed
}
{ account_id: string }                     # verified_domains/{domain}
```

A member row written by auto-join or migration carries `invited_by:
"domain:<domain>"`; a migrated one also `migrated_from`. A person left in
another account by the holder's admins has `domain_exempt: true` (with
`domain_exempt_by` / `_at` / `_domain`) on that other row.

### `workspaces/{name}` (billing.opteryx's own record)

Existing fields plus:

```
{
  billing_account: string,            # replaces the free-text field
  members: [{identity, role}],        # populated explicitly at creation —
                                       # see Workspaces below, not auto-derived
                                       # from account.members
}
```

**Deliberately not here:** lock/soft-delete state (`locked_by`, `locked_at`,
`deleted_at`). An earlier pass of this doc put them on this doc; they moved
to the namespace's own metadata in the `catalogs` Firestore database instead
— see [Soft-delete visibility](#cross-cutting-rules) for why (short version:
`opteryx_catalog` has to be able to hide a deleted workspace from every
query and dataset listing without a live cross-database call to
billing.opteryx on that path, so the state needs to live where
`opteryx_catalog` already looks).

## Plans

Four of them. **All four are metered** — a usage event is written for every
query on every plan, house included. What the plan changes is whether limits
are enforced against that usage, and who gets charged for it.

| Plan | Metered | Limited | Reached by |
|---|---|---|---|
| `free` | yes | yes | No billing account, or a billing account with no payment method attached |
| `prepaid` | yes | yes | Credit purchased up front, card attached |
| `payg` | yes | **no** | Card attached, charged in arrears |
| `house` | yes | **no** | The `opteryx` account only — never charged |

**Service accounts are the plan-gated feature.** A service account is a
machine identity created in `authenticate.opteryx` — a CI job, a script — and
it is attached to a billing account as a member of its own, so its usage lands
on that bill. How many a plan may hold is what makes it a paid feature:

| Effective plan | Service accounts |
|---|---|
| `free` | 0 |
| `prepaid` | 5 |
| `payg` | 25 |
| `house` | unlimited |

Keyed on the **effective** plan, so detaching the card closes the door the
same way it drops usage back to free-tier limits. Existing service accounts
are never deleted by a downgrade — nothing revokes, the limit only refuses to
add. Silently breaking a customer's CI because a card expired is not a
downgrade, it is an outage.

**"Metered" is not the same as "billed".** The house account is metered
precisely because its usage still has to be visible: internal queries and
system tasks are exactly the thing you want a number for.
`opteryx-core`'s `write_billing_event`
([managers/billing/\_\_init\_\_.py](../../opteryx-core/opteryx/managers/billing/__init__.py)) has no exemption path
and shouldn't gain one — the house account is exempted at the *charging and
limiting* end, not at the metering end.

**The stored `plan` field is intent; the enforced plan is derived.** Two of
the transitions are driven by state that doesn't live in that field, so
reading `account.plan` directly is wrong — resolve through
`effective_plan(account_id, account)` in `app/billing_accounts.py`:

- `billing_account: null` → `free`. The day-0 state for every newly
  registered identity (see `register.opteryx` below), and a normal one — not
  an error.
- **No payment method attached → `free`, whatever `plan` says.** This
  applies to `prepaid` as well as `payg`: detaching the card drops the
  account to free-tier limits regardless of any remaining credit balance.
  Deliberate — one rule, no per-plan carve-out, and no path to uncapped or
  discounted usage with nothing on file to charge.
- **`house` is reserved to the house account.** `plan: "house"` on any
  document whose ID isn't `opteryx` is ignored and resolved by the normal
  rules, so a bad write to some other account's `plan` can't mint uncapped
  usage. The house account is the one exemption from the payment-method rule
  above — it is never charged, so it never has a card.

**The house account is an existing document with a fixed ID.** It is already
provisioned, on `plan: "house"`, under the literal document ID `opteryx` —
not an auto-generated one, because that's the value `opteryx-core` stamps
onto unattributed billing events (`DEFAULT_BILLING_ACCOUNT = "opteryx"`, same
file as above), so usage arriving without an identified account has to
resolve to it.

Nothing creates it, and nothing should: `POST /v1/accounts` always allocates
an auto-ID and always starts on `free`, so the house account is unreachable
through the API by construction. Two consequences of it being a hand-made
document rather than an API-made one:

- It may predate fields `new_account_doc` now writes. `effective_plan`
  handles that for the field that matters — the `house` branch is evaluated
  *before* the payment-method rule, so a document with no `payment_method`
  key at all still resolves to `house`.
- `DELETE /v1/accounts/opteryx` is not specially blocked. It requires an
  active `billing_admin` member row on the house account, so it's only
  reachable if someone has been made one; worth knowing rather than
  assuming the ID is protected.

## `authenticate.opteryx` change: JWT minting

`billing_account` stays a single cached string in claims — **no consumer
changes** in `policy.opteryx` or elsewhere. What changes is where
`core.py`'s minting logic gets the value: today it reads the user record's
`billing_account` field ([core.py:265,346](../../authenticate.opteryx/app/core.py)); it needs to instead
look up the user's `billing_accounts/*/members/{identity}` row (collection
group query, `status == "active"`) and cache that account's id — trivial
now that membership is exclusive, no "which one is current" branch needed.

Same trick extended to the age gate: mint also caches `billing_eligible_at`
(the `eligible_at` from the member doc) into claims, so `policy.opteryx` can
enforce the 24h-membership rule from the token alone — no live call to
billing.opteryx on the hot CRUD path, consistent with how `billing_account`
itself is already handled.

The member row's `role` is cached the same way, as a `billing_role` claim
(`"billing_admin" | "member"`, `null` with no active membership) — free, since
the lookup already reads the whole document. It is **advisory only**: for
read-side decisions like hiding account-admin UI a caller can't use. Roles
change mid-token-lifetime, so authorization stays a live re-read of the member
doc in billing.opteryx's own `_require_billing_admin`. Unlike
`billing_eligible_at`, this claim is deliberately *not* something a consumer
should enforce from the token alone.

This means `authenticate.opteryx` needs read access to the `billing_accounts`
collection group at mint time. Fleet convention already leans this way —
`policy.opteryx` reads two separate Firestore databases directly
(`_get_firestore_client(database="(default)")` and `database="catalogs"`,
[access.py:232,390](../../policy.opteryx/app/routes/v1/access.py)) rather than calling out over HTTP — so
the natural move is a direct Firestore read here too, not an HTTP call to
billing.opteryx. Flagging it as a decision rather than assuming it silently:
this creates a standing dependency from `authenticate.opteryx` onto
billing.opteryx's Firestore project/database.

## Endpoints

### Accounts — `/v1/accounts`

| Method | Path | Notes |
|---|---|---|
| POST | `/v1/accounts` | Create. Caller becomes first `billing_admin`. |
| GET | `/v1/accounts` | List accounts the caller is a member of. |
| GET | `/v1/accounts/{id}` | Read. |
| PATCH | `/v1/accounts/{id}` | Partial update: name, tax id, address, `member_min_age_ms`. |
| DELETE | `/v1/accounts/{id}` | Soft-delete (`status: deactivated`). **409 if any workspace still references this account.** Cascades: deletes all member subdocs; those users' next JWT mint resolves `billing_account: null` → free plan. |

### Payment methods & payments — `/v1/accounts/{id}/payment-methods`, `/v1/accounts/{id}/payments`

| Method | Path | Notes |
|---|---|---|
| POST | `/v1/accounts/{id}/payment-methods` | Attach via Stripe token — replaces the existing one, if any. |
| GET | `/v1/accounts/{id}/payment-methods` | Read the single attached method, or `null`. |
| DELETE | `/v1/accounts/{id}/payment-methods` | Detach. No `{pm_id}` — there's only ever one. |
| POST | `/v1/accounts/{id}/payments` | Ad hoc charge against the attached method. 400 if none attached. |

`GET /v1/invoices`, `/v1/invoices/{id}` unchanged for now.

### Members — `/v1/accounts/{id}/members`

| Method | Path | Notes |
|---|---|---|
| POST | `/v1/accounts/{id}/members` | Invite: creates `status: pending` doc with `invite_expires_at = now + 7d`, sends email via `register.opteryx`'s `app/email/` sender. 409 if invitee already has an active/pending membership elsewhere. Re-inviting a still-pending identity resets the 7-day clock. |
| GET | `/v1/accounts/{id}/members` | List. Expired pending rows (`now > invite_expires_at`) are filtered out of the response and lazily deleted when encountered — no separate sweep job needed given the low write rate. |
| POST | `/v1/accounts/{id}/members/{identity}/accept` | Invitee (authenticated as `{identity}`) flips `pending` → `active`, stamps `added_at`/`eligible_at`/`min_age_ms` at **acceptance** time — this is when the age-gate clock starts. 410 if `now > invite_expires_at`. |
| DELETE | `/v1/accounts/{id}/members/{identity}` | Remove (also the path for withdrawing an unaccepted invite). |
| PATCH | `/v1/accounts/{id}/members/{identity}` | `{role: "billing_admin"\|"member"}`. |

### Domains — `/v1/accounts/{id}/domains`, `/v1/domains`

The public reference (status codes, bodies, limits) is
`app/routes/v1/domain_docs.py`, published as the Control API's Domains
section; the operator runbook is [../runbooks/domain-locking.md](../runbooks/domain-locking.md).

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/accounts/{id}/domains` | List claims. `billing_admin`. |
| POST | `/v1/accounts/{id}/domains` | Claim; returns the TXT record. Idempotent. 409 if another account has *verified* it. Public providers refused. |
| POST | `/v1/accounts/{id}/domains/{domain}/verify` | DNS check. Verifies a pending or revoked claim (and writes the registry doc); recovers an `at_risk` one. |
| PATCH | `/v1/accounts/{id}/domains/{domain}` | Policy. Only on `verified` / `at_risk`. |
| DELETE | `/v1/accounts/{id}/domains/{domain}` | Release: enforcing → `revoked`, pending → deleted; registry doc removed if it names this account. Nobody moves. |
| GET | `/v1/accounts/{id}/domains/{domain}/affected` | People in other accounts the claim covers, with `blockers`. |
| POST | `/v1/accounts/{id}/domains/{domain}/affected/{identity}` | `grandfather` or `migrate` one of them. |
| POST | `/v1/domains/self-join` | Caller joins the holder, if `auto_join`, verified, and an address is confirmed. |
| GET | `/v1/domains/me` | Caller's state, for the account-less screen. Never names the holder. |
| GET | `/v1/domains/lookup?email=` | Booleans only; rate-limited. |
| POST | `/v1/internal/domains/reverify` | Daily re-check. Scheduler only (OIDC, `DOMAIN_REVERIFY_CALLER_SUBS`); not in the public reference. |
| POST | `/v1/internal/workspace-accounts/delete-unused` | Daily. Deletes dropped workspaces' Google accounts from `WORKSPACE_ACCOUNTS_PROJECT`. Scheduler only (OIDC, `WORKSPACE_ACCOUNTS_CALLER_SUBS`); not in the public reference. |

The lock is also checked by `POST /v1/accounts` (which may *join* the caller to
the holder instead, answering 200), invite, accept, and the genesis grantees of
`PUT /v1/workspaces/{name}`: 409 `domain_locked` / `conflicting_claims` /
`email_unusable`, 504 `claim_unavailable`.

### Service accounts — `/v1/accounts/{id}/service-accounts`

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/accounts/{id}/service-accounts` | List, plus `quota: {plan, used, limit}` so a caller can render "3 of 5 used" without knowing the plan table. Any active member. |
| POST | `/v1/accounts/{id}/service-accounts` | `{identity}` — claims a seat, writing an active `service_account` member row. **402** when the plan has no room: the caller is permitted, the plan is what refuses. 409 if the identity already belongs to any billing account (membership is exclusive for machines exactly as for people). Any active member, not only a `billing_admin` — it is the ordinary way a developer gives a CI job an identity, and routing every one through a billing admin would make the feature unusable on the accounts that pay for it. The row records who did it. |
| DELETE | `/v1/accounts/{id}/service-accounts/{identity}` | Release the seat. Any active member; not reachable by the service account itself. |

Called by `authenticate.opteryx`, forwarding the original caller's JWT rather
than a service-to-service credential — the same choice the invite path makes
when calling `register.opteryx`, so the audit trail names the human who acted.

**The seat is claimed before the identity exists.** `authenticate.opteryx`
POSTs here first, then writes its own client record, and releases the seat if
that fails. The other order risks the worse failure: a service account that
authenticates and is billed to nobody. A seat with nothing behind it is
visible, removable, and rolled back anyway.

### Workspaces — `/v1/workspaces/{name}`

| Method | Path | Notes |
|---|---|---|
| PUT | `/v1/workspaces/{name}` | Idempotent create. Body: `{billing_account, members: [{identity, role}]}` — explicit add-user/add-role step, mirroring the workspace management page, rather than auto-populating every account billing_admin as owner. Caller must be a `billing_admin` on `billing_account` to create. |
| DELETE | `/v1/workspaces/{name}` | Starts 24h soft-delete, reusing the tombstone/sweep pattern (`dropped_sweep.py`, `expiration.py`) at namespace level — see below. Caller must be a `billing_admin` on the workspace's account. Blocked (423) while locked. |
| POST | `/v1/workspaces/{name}/restore` | Within the 24h window, un-deletes. Owner only. |
| GET | `/v1/accounts/{id}/workspaces` | **Manage-workspaces listing.** Active workspaces under the account, visible to any member. Soft-deleted-but-still-in-grace-period workspaces are included *only* in the rows where the caller is an owner — this is the one surface where a deleted workspace is visible at all. See [Soft-delete visibility](#cross-cutting-rules) below. |

**No lock/unlock endpoints.** An earlier pass of this doc had `PUT`/`DELETE
/v1/workspaces/{name}/lock`. The lock is a property of the workspace, so it
is set and cleared in SQL against the workspace instead — `ALTER WORKSPACE
<name> SET delete_protection TO OFF` — not over this API. billing.opteryx
only *reads* the resulting state (`locked-by`/`locked-at-ms`), to return 423
on `DELETE` and to render the lock column in the manage-workspaces listing.

## Cross-cutting rules

- **Free plan default.** `billing_account: null` is a normal, common state — every CRUD/quota check treats it as "free tier limits," not an error. So is an account with no payment method attached; see [Plans](#plans) for the full resolution order.
- **Age gate.** A member can't CRUD any resource under the account until `now >= claims.billing_eligible_at`. Enforced from the JWT, not a live lookup. Threshold changes are non-retroactive (see member doc shape above).
- **Soft-delete + lock**, workspaces today. Same shape (`locked_by`/`locked_at`/`deleted_at`, 24h sweep, lock set/cleared in SQL rather than over this API) is intended to extend to collections and datasets — see [opteryx-catalog](#opteryx-catalog-opteryx_catalog-library) below.
- **Soft-delete visibility — revised, narrower than the first pass above.**
  A `deleted_at`-set workspace is invisible on *every* surface except one:
  the manage-workspaces listing, and only for its owners. Concretely:

  - `GET /v1/workspaces/{name}` (single-resource lookup): not-found once
    `deleted_at` is set, **for everyone, including owners** — no exception.
    Retracting what an earlier pass of this doc said here; owners don't get
    special treatment on this call.
  - Data queries (`flight.opteryx`, `agent.opteryx` executing SQL against
    the catalog) and dataset-browsing surfaces (`describe.opteryx`,
    `odata.opteryx` listing what's in a workspace — "the datasets page"):
    not-found / empty, same as above, no exception for anyone.
  - `GET /v1/accounts/{id}/workspaces` — **new endpoint**, the manage-
    workspaces listing this design was missing. This is the *only* place a
    soft-deleted workspace appears, and only in the response for a caller
    who is one of that workspace's owners — that's how they find it to call
    `POST /v1/workspaces/{name}/restore`.

  **Why this has to be enforced in one place, not four.** Data queries and
  dataset listings both go through `opteryx_catalog` regardless of which
  service is asking — `flight.opteryx`, `agent.opteryx`, `describe.opteryx`,
  and `odata.opteryx` all import the library directly rather than calling
  each other. If "hide once deleted" were implemented as a check in each of
  those four services, it'd need to be re-implemented and kept in sync four
  times. Enforcing it once, inside `opteryx_catalog`'s namespace lookup path
  (the equivalent of the dataset-level lock check proposed for
  `drop_dataset()` below, but for reads of a namespace rather than deletes),
  makes every consumer correct for free — same argument as the
  `drop_dataset()` lock check, just applied to lookups instead of drops.

  **That in turn means `deleted_at` (and `locked_by`/`locked_at`) can't live
  only in a billing.opteryx-only collection** — if they did, `opteryx_catalog`
  would need a live cross-database read to billing.opteryx on every query's
  namespace lookup, which is exactly the hot-path coupling this design has
  avoided everywhere else (see the JWT-caching approach for `billing_account`
  and `billing_eligible_at`). Instead, workspace soft-delete/lock state
  should live on the namespace's own metadata in the `catalogs` Firestore
  database — the one `policy.opteryx` and `opteryx_catalog` already share —
  and billing.opteryx's `DELETE` endpoint writes there (via a new
  namespace-level tombstone capability in `opteryx_catalog`, see below)
  instead of keeping its own separate copy. The lock lands in the same place
  from the other direction — `ALTER WORKSPACE ... SET delete_protection`,
  which is already executing against that database. billing.opteryx's own
  `workspaces/{name}` doc keeps the fields that are genuinely its own
  concern — `billing_account`, `members` — not the deletion/lock state.

  One consequence worth flagging: `GET /v1/accounts/{id}/workspaces` now has
  to read from two places to render one row — billing.opteryx's own doc for
  `billing_account`/`members`, and the `catalogs` database for
  `deleted_at`/lock state. That's fine for a low-traffic manage-page call
  (unlike the per-query hot path this design has been protecting elsewhere),
  but it's a real join, not a single Firestore read, and worth knowing
  going in.

## Changes required in other repos

This rewrite doesn't stay inside billing.opteryx. Four other repos need
changes for the design above to actually work end to end.

### `authenticate.opteryx`

- `core.py:265,346` and `app/routes/user.py:70`: stop reading
  `billing_account` off the user record; mint from the `billing_accounts`
  collection group instead (see JWT minting section above).
- Add `billing_eligible_at` and `billing_role` to minted claims, sourced from
  the same membership row.
- New Firestore read dependency on billing.opteryx's project/database — needs
  whatever IAM/service-account wiring the other cross-database reads in this
  fleet already use (`policy.opteryx` reading the `catalogs` database is the
  precedent).

### `register.opteryx`

- **Confirmed: day-0 billing account is `null`.** Today, self-service
  registration always assigns a billing account: `billing_account:
  billing_account or client_id` ([register.py:129-136](../../register.opteryx/app/routes/register.py)) and
  username-based registration defaults `billing_account: username`
  ([register.py:389](../../register.opteryx/app/routes/register.py)) — every self-registered identity is
  implicitly its own billing account today. That goes away: remove the
  `billing_account` form field and both write sites entirely, rather than
  writing an explicit `null` — the field shouldn't be stored on the
  client/user record at all anymore, since it's derived at JWT-mint time in
  `authenticate.opteryx` from `billing_accounts` membership. A brand-new
  identity has no membership row, mint resolves `billing_account: null`, and
  that's the free-plan default.
- **This is a one-directional dependency, and it points the other way.**
  `register.opteryx` itself needs **no new access to billing.opteryx** — it
  doesn't read accounts, doesn't check membership, doesn't call out
  anywhere. The only integration point is email, and it's billing.opteryx
  that depends on register.opteryx, not the reverse.

- **Email mechanism: resolved, and now implemented (REG-2).**
  `POST /invitations/email` in register.opteryx, Bearer-JWT-authenticated —
  billing.opteryx forwards the *original caller's* JWT (the inviting
  billing_admin's token) as the `Authorization` header, rather than minting
  or holding any service-to-service credential. Body shape and full details
  in implementation-tickets.md's REG-2 entry — BILL-4 must match that body
  shape exactly, it's load-bearing now, not a naming detail. One thing to
  carry forward: register.opteryx logs the caller's `sub` for attribution
  and validates the JWT is signed/active, but does not re-check whether
  that identity is actually a billing_admin on the account — billing.opteryx
  must have already confirmed that before calling.

  Two things follow from "use the caller's JWT" specifically:
  - **register.opteryx needs Bearer-JWT auth for the first time.** Every
    existing route in `app/routes/account.py`/`register.py` is either
    unauthenticated or driven by a token embedded in the URL/body (password
    reset, confirm-email) — none use `require_bearer_token` the way
    billing.opteryx's own routes do ([invoices.py](../../billing.opteryx/app/routes/v1/invoices.py)). This new
    route is the first place that dependency gets added to register.opteryx.
  - **register.opteryx doesn't need to re-decide authorization** — it only
    needs to confirm the token is validly signed and active. The actual
    "is this caller allowed to invite someone to this account" decision
    already happened in billing.opteryx before this call was made; forwarding
    the real JWT is about keeping the action attributable to the actual
    human in register.opteryx's logs/audit trail, not about granting
    register.opteryx a say in whether the invite is allowed.

### `policy.opteryx`

- New authorization check alongside the existing owner/admin/writer/reader
  and blocked-status checks ([access.py:640-662](../../policy.opteryx/app/routes/v1/access.py)): reject CRUD when
  `now < claims.billing_eligible_at`.
- Workspace creation's genesis grant (`PUT /v1/workspaces/{name}` in
  billing.opteryx) needs to call into `policy.opteryx` to create the initial
  owner/role policies for each `{identity, role}` pair supplied at creation.
  **Correction**: this doc previously described this as extending an
  "existing genesis pattern." An implementation pass searched `policy.opteryx`
  and every sibling repo exhaustively and found no such code anywhere —
  `create_policy` unconditionally rejects self-grants with no bootstrap
  carve-out, and nothing else creates an initial owner policy. The
  single-caller-becomes-owner genesis grant was evidently designed in an
  earlier conversation but never actually built. POL-2 is net-new
  functionality, not an extension — see implementation-tickets.md.
- **Resolved**: reads/writes against a soft-deleted workspace are a hard
  block for everyone, no `deleted_at`-but-still-usable window. See
  [Soft-delete visibility](#cross-cutting-rules) — this is enforced at the
  `opteryx_catalog` lookup layer, not as a `policy.opteryx`-specific check,
  so `policy.opteryx` doesn't need new logic here beyond the age-gate check
  above: a deleted namespace simply won't resolve to anything for it to
  check access against.

### `opteryx-catalog` (`opteryx_catalog` library)

Read the actual library before writing this, because the terminology in
earlier passes of this doc was loose in a way that would have led to a wrong
design. The real hierarchy, straight from the class docstring
([opteryx_catalog.py:168](../../opteryx-catalog/opteryx_catalog/opteryx_catalog.py)):

```
catalog -> workspace -> collection -> dataset|view
```

`workspace` is a top-level Firestore collection
(`self._catalog_ref = firestore_client.collection(workspace)`,
[opteryx_catalog.py:191](../../opteryx-catalog/opteryx_catalog/opteryx_catalog.py)) — this is the same "workspace" billing.opteryx
and `policy.opteryx` mean. `collection` (`create_collection`,
`list_collections`, `_collection_ref`) is a *document inside* that, one
level below workspace, one above dataset/view — this is the "collections"
the very first round of this doc meant when it said "extend the lock to
collections and datasets." So there are genuinely three levels needing this
treatment, not two: **workspace, collection, dataset**. (View drop already
exists too — `drop_view` mirrors `drop_dataset` — but views aren't in scope
here since nothing above asked for it.)

It's a library, imported directly by at least six services (`agent.opteryx`,
`describe.opteryx`, `flight.opteryx`, `odata.opteryx`, `upload.opteryx`,
`worker.opteryx`), no FastAPI app of its own — so every check below has to
live inside the library itself, not in a calling service's route handler,
or it'd need to be duplicated six-plus times and drift.

**Workspace level — the piece that's new to this repo:**

There's already a workspace-level metadata document sitting mostly unused
for exactly this: `_catalog_ref.document("$properties")`, created in
`__init__` with `billing-account-id` and `owner` fields that are always
written as `None`/`None` and — as far as I can find — never populated
anywhere else in the library ([opteryx_catalog.py:196-207](../../opteryx-catalog/opteryx_catalog/opteryx_catalog.py)). That's the
natural home for this, not a new document:

- Extend `$properties` with `deleted-at-ms`, `deleted-by`, `locked-by`,
  `locked-at-ms` — matching the existing field-naming convention in this
  file (kebab-case-ish keys like `timestamp-ms`, `dropped-at-ms`,
  `dropped-by`; not the snake_case used elsewhere in this doc for
  billing.opteryx's own Firestore fields).
- **Enforcement point: `__init__` itself**, not a check sprinkled across
  every read method. `__init__` already fetches `props_ref.get()` to decide
  whether to create the doc (lines 196-207) — extend that same read: if the
  doc exists and `deleted-at-ms` is set, raise (a new
  `WorkspaceDeleted`/`WorkspaceNotFound`-style exception) instead of
  proceeding, so a caller can never even obtain a working `OpteryxCatalog`
  handle for a deleted workspace. Every consuming service already
  constructs one of these per request, so this one change is what makes
  `flight.opteryx`/`agent.opteryx` queries and
  `describe.opteryx`/`odata.opteryx` dataset listings all fail closed for
  free — none of those four services need their own changes.
  The manage-workspaces listing and the restore call are the two paths that
  legitimately need to reach a deleted workspace anyway — give
  `__init__` an `include_deleted: bool = False` param they pass explicitly,
  rather than making the safe path optional everywhere else.
- New methods, mirroring `drop_dataset`'s existing shape (author required,
  `emit_audit` + `send_webhook` calls, [opteryx_catalog.py:567-616](../../opteryx-catalog/opteryx_catalog/opteryx_catalog.py)):
  `soft_delete_workspace(author)`, `restore_workspace(author)`,
  `lock_workspace(author)`, `unlock_workspace(author)`. The first two back
  billing.opteryx's `DELETE /v1/workspaces/{name}` and `POST .../restore`
  directly; the lock pair backs `ALTER WORKSPACE ... SET delete_protection`
  in the engine, not any billing.opteryx endpoint.
- **Cross-workspace tombstone registry**, for the 24h sweep to find
  candidates without enumerating every workspace name blindly. Dataset
  tombstones live *inside* the workspace they were dropped from
  (`_catalog_ref.document("$dropped").collection("datasets")`,
  [opteryx_catalog.py:255-257](../../opteryx-catalog/opteryx_catalog/opteryx_catalog.py)) — that pattern doesn't work for a
  workspace tombstoning *itself*, so `soft_delete_workspace()` also writes
  to a new root-level `$dropped-workspaces` collection (a sibling to every
  workspace's own top-level collection, same Firestore database), parallel
  to `_tombstones_collection()`/`list_dropped_datasets()`/
  `delete_tombstone()` but scoped one level up.
- **Sweep, after 24h**: a new job (same shape as `dropped_sweep.py`, reading
  the registry above instead of a single workspace's tombstones) walks each
  overdue workspace's collections and datasets, calling the *existing*
  `drop_dataset()` for each dataset (already reclaims storage via the
  current `dropped_sweep.py`/`expiration.py` path — nothing new needed
  there) and the new `drop_collection()` (below) for each collection, then
  removes the `$properties` doc and the workspace's tombstone entry. This
  reuses essentially all the existing per-dataset reclamation machinery —
  the only genuinely new sweep logic is the outer walk. Job hosting isn't a
  new question — `xb500.opteryx`'s `app/operations/trigger_expiration.py`
  already invokes `opteryx_catalog.catalog.expiration` on a schedule, so the
  new workspace sweep is another operation in that same service, not a new
  piece of scheduling infrastructure.

**Major correction — this entire section was reinventing something that
already exists.** Both the previous pass's authorization design and its
"the parser has an opinion" section were wrong, not just incomplete. A
background investigation (spawned to check whether `DROP` is
authorization-gated at all — see the chip that ran alongside this doc)
found the real answer, and re-checking the actual code confirms it in full:

- **`DROP COLLECTION` already works, end to end, today.** A SQL rewriter —
  `sql_rewriter.rewrite_drop_collection`
  ([sql_rewriter/\_\_init\_\_.py:276-288](../../opteryx-core/opteryx/planner/sql_rewriter/__init__.py)) — rewrites `DROP COLLECTION x` to
  `DROP SCHEMA x` *before* the statement reaches the parser, specifically
  because (per its own docstring) sqlparser-rs has no `COLLECTION` object
  type. That's why my direct test against `sqloxide.parse_sql` in the
  previous pass saw `DROP COLLECTION` rejected — I was calling the raw
  parser, bypassing the rewrite layer that makes the *statement Opteryx
  actually accepts* different from what the bare grammar accepts. Wrong
  layer to test against, and I should have gone looking for a rewriter
  before concluding the syntax was unsupported.
- From there: `logical_planner.py:1942-1960` already has the `elif
  object_type == "Schema"` branch (with a comment explicitly naming the
  rewrite above), building a `LogicalPlanStepType.DropCollection` node
  (already defined, `logical_planner.py:73`). The binder already checks
  authorization — `visit_drop_collection`
  ([planner/binder/relation.py:69-100](../../opteryx-core/opteryx/planner/binder/relation.py)) calls
  `can_perform_action(context.execution_context, collection_name,
  action="DROP")`, same as `visit_drop_relation` does for `DROP TABLE`
  ([relation.py:41-66](../../opteryx-core/opteryx/planner/binder/relation.py)). The connector already calls
  `catalog.drop_collection(relative_id, author=author)`
  ([opteryx_connector.py:701-721](../../opteryx-core/opteryx/connectors/opteryx_connector.py)). And `opteryx_catalog.drop_collection()`
  already exists ([opteryx_catalog.py:714-741](../../opteryx-catalog/opteryx_catalog/opteryx_catalog.py)) — it refuses on a non-empty
  collection (`CollectionNotEmpty`) rather than cascading through child
  datasets, which is a better, more conservative design than the
  cascade-and-drop-everything behavior the previous pass of this doc
  proposed. There's real test coverage for this
  (`opteryx-core/tests/unit/test_sql_rewriter_drop_collection.py`,
  `opteryx-catalog`'s `tests/storage/test_catalog_ddl_delegation.py`)
  — this is finished, working code, not a stub.
- **Authorization for `DROP` (table and collection both) already exists,
  and it doesn't live where the previous pass of this doc put it.** It's
  `opteryx-core/opteryx/managers/permissions/__init__.py`'s
  `can_perform_action()`, called from the **binder** — before the connector
  or `opteryx_catalog` are ever reached — checking `execution_context.
  access_policies` (a list of `{pattern, role}` policies already attached
  to the query's execution context) against a per-action role table
  (`DROP`/`ALTER`/`MANIFEST` all require `owner`; `CREATE`/`WRITE`/`UPDATE`
  allow `writer` or `owner`). The previous pass's "authorization belongs in
  `drop_dataset()` itself, reimplementing `_check_pattern_access`" was
  wrong on two counts: wrong location (the binder, not the catalog
  library), and unnecessary (nothing needs reimplementing — it's already
  built and tested).

**What's left, once the pieces that already exist are subtracted:**
`opteryx_catalog.drop_dataset()` and `drop_collection()` still need the
**lock** field/check this design introduces (`locked-by`/`locked-at-ms`) —
that's genuinely new, unrelated to the pre-existing DROP/permission system,
which has no concept of a two-person deniability lock. Nothing else in this
section needs building — see the updated tickets doc.
