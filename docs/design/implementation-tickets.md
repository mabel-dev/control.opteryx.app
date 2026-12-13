# billing.opteryx API v2 — implementation tickets

Derived from [api-v2.md](api-v2.md) — that doc has the full rationale for
every decision here; this one just breaks the work into repo-scoped,
sequenceable tickets. Ticket IDs are local to this doc (not filed anywhere
yet) — `CAT-*` (opteryx-catalog), `CORE-*` (opteryx-core), `BILL-*`
(billing.opteryx), `AUTH-*` (authenticate.opteryx), `REG-*`
(register.opteryx), `POL-*` (policy.opteryx), `OPS-*` (xb500.opteryx).

## Cross-repo sequencing

This can't all land in one PR-shaped order — some tickets are load-bearing
for others across repo boundaries. Rough phases, parallel within each:

```
Phase 0 (no cross-repo deps)
  CAT-1, CAT-5, POL-2, BILL-1, REG-2

Phase 1 (needs Phase 0)
  CAT-2, CAT-3
  BILL-2, BILL-3, BILL-4 (need BILL-1; BILL-4 needs REG-2)

Phase 2 (needs Phase 0/1) — strict order within this phase, see AUTH-1
  AUTH-1 (needs BILL-1 schema live)  →  REG-1 (must follow AUTH-1)

Phase 3 (needs Phase 1/2)
  BILL-5, BILL-6 (need CAT-2, POL-2)
  POL-1 (needs AUTH-1)

Phase 4 (needs Phase 1)
  CAT-4  →  OPS-1
```

(No `opteryx-core` tickets — that work turned out to already exist; see the
`opteryx-core` section below.)

The one hard ordering constraint, not just a convenience: **AUTH-1 before
REG-1**. AUTH-1 stops *reading* the user record's `billing_account` field;
REG-1 stops *writing* it. Doing REG-1 first leaves a window where
`authenticate.opteryx` still reads a field nothing writes for new users —
harmless by accident (falls through to the old `or username` default) but
not the intended behavior. Doing AUTH-1 first means the field becomes
dead/ignored immediately, and REG-1 is then just cleanup with no behavioral
risk.

---

## `opteryx-catalog` (`opteryx_catalog`)

### CAT-1, CAT-2, CAT-3, CAT-5 — **done**, implemented in a background pass

165/165 tests pass (144 pre-existing + 21 new in `tests/test_workspace_lifecycle.py`).
New exception classes `CollectionLocked`/`DatasetLocked`/`WorkspaceDeleted`
in `exceptions.py`; new webhook payload builders in `webhooks/events.py`.
Two things worth knowing before building on this:

- **`restore_workspace()` also deletes the workspace's `$dropped-workspaces`
  tombstone**, beyond what CAT-2 originally specified (just clearing
  `deleted-at-ms`/`deleted-by`). Deliberate: without it, a workspace
  restored inside the 24h window would still be a candidate for CAT-4's
  (not-yet-built) sweep and get hard-deleted later anyway — a correctness
  bug, not a cosmetic gap. Worth a second look once CAT-4 is actually built,
  since it was reasoned through without that code to check against.
- **The `__init__` gate deliberately does not share a broad `except
  Exception` with the existence-check read** — a transient Firestore read
  failure is tolerated (existing behavior), but a `WorkspaceDeleted` raise
  always propagates. Verified load-bearing (not vacuously passing) by
  temporarily reproducing the "one broad except" version and confirming the
  new test catches it.

### CAT-1: Workspace-level soft-delete/lock fields + construction-time gate
- Extend the existing `$properties` doc (`opteryx_catalog.py:196-207`) with
  `deleted-at-ms`, `deleted-by`, `locked-by`, `locked-at-ms`.
- `__init__` already fetches `props_ref.get()` — extend that read: if
  `deleted-at-ms` is set, raise (new `WorkspaceDeleted` exception) instead
  of completing construction.
- New `include_deleted: bool = False` constructor param for the two
  legitimate exceptions (manage-listing, restore).
- **Acceptance**: constructing `OpteryxCatalog` for a workspace with
  `deleted-at-ms` set raises by default; `include_deleted=True` succeeds and
  the fields are readable. No changes needed to `list_collections`,
  `list_datasets`, `load_dataset`, or any other read method — this one gate
  is what makes them all fail closed.
- Depends on: nothing.

### CAT-2: Workspace lifecycle methods
- `soft_delete_workspace(author)`, `restore_workspace(author)`,
  `lock_workspace(author)`, `unlock_workspace(author)` — mirror
  `drop_dataset`'s shape (`opteryx_catalog.py:567-616`): `emit_audit` +
  `send_webhook` on each.
- These methods do **not** enforce identity rules — that belongs to whoever
  calls them: billing.opteryx for delete/restore (where the authorization
  decision and the call both originate with nothing in between — see
  api-v2.md's "unit doing the work" section), and the engine's
  `ALTER WORKSPACE ... SET delete_protection` path for lock/unlock. These
  methods just execute what's asked and record who asked.
- Depends on: CAT-1 (same doc).

### CAT-3: Root-level `$dropped-workspaces` tombstone registry
- New Firestore collection at the database root (sibling to every
  workspace's own top-level collection) — dataset tombstones live *inside*
  their workspace (`_tombstones_collection()`, `opteryx_catalog.py:255-257`),
  which doesn't work for a workspace tombstoning itself.
- `soft_delete_workspace()` (CAT-2) writes an entry here; sweep (CAT-4)
  reads and clears it.
- Depends on: CAT-2.

### CAT-4: Workspace sweep (24h)
- New job, same shape as `dropped_sweep.py`: reads `$dropped-workspaces`
  for entries past the grace period, and for each one calls the existing
  `drop_dataset()` per dataset and the existing `drop_collection()` per
  collection, then removes the `$properties` doc and the tombstone entry.
  Note `drop_collection()` refuses on a non-empty collection (see CAT-5
  below) — the sweep must drop each collection's datasets first, then the
  collection, not the reverse.
- Reuses existing per-dataset storage reclamation entirely — no changes to
  `dropped_sweep.py`/`expiration.py` themselves.
- Depends on: CAT-3.

### CAT-5: Lock fields for `drop_dataset()` and `drop_collection()`
- **Scope corrected** from an earlier pass of this ticket, which proposed
  adding owner/admin authorization checks here and building
  `drop_collection()` from scratch — both already exist and are already
  tested (`opteryx_catalog.py:714-741` for `drop_collection`, which
  correctly refuses on a non-empty collection rather than cascading; the
  authorization check lives in `opteryx-core`'s binder via
  `can_perform_action()`, not in this library at all — see api-v2.md's
  correction). Only the **lock** is genuinely new here — this design's
  two-person deniability mechanism has no equivalent in the existing
  DROP/permission system.
- Add `locked-by`/`locked-at-ms` to both the dataset document and the
  collection document; `drop_dataset()` and `drop_collection()` each refuse
  while their own lock is set (same precondition-check style as the
  existing `if not doc.exists:` checks already in both methods).
- Depends on: nothing (both target methods already exist).

---

## `opteryx-core`

**No tickets here.** `DROP COLLECTION` — parsing, permission-checking, and
connector wiring — already exists end to end and is already tested
(`tests/unit/test_sql_rewriter_drop_collection.py`,
`tests/storage/test_catalog_ddl_delegation.py`). An earlier pass of this
doc proposed building `DROP SCHEMA` support from scratch, based on testing
the raw parser directly and missing the SQL-rewrite layer
(`sql_rewriter.rewrite_drop_collection`) that turns `DROP COLLECTION` into
`DROP SCHEMA` before parsing — see the correction in api-v2.md. The only
follow-on work is CAT-5's lock fields, which surface here automatically
once added (a locked dataset/collection raising in `opteryx_catalog` will
propagate up through the existing connector → binder → query-error path
with no `opteryx-core` code changes needed).

---

## `billing.opteryx`

### BILL-1: `billing_accounts` Firestore schema + shared access helpers
- Foundational: `billing_accounts/{id}` doc, `members/{identity}`
  subcollection, embedded `payment_method` field — shapes exactly as in
  api-v2.md's Data Model section.
- Firestore composite index for the collection-group membership-exclusivity
  query (`identity`, `status`) used by invite/accept.
- Depends on: nothing.

### BILL-2: Accounts endpoints — **done**
- `POST /v1/accounts`, `GET /v1/accounts`, `GET /v1/accounts/{id}`,
  `PATCH /v1/accounts/{id}`, `DELETE /v1/accounts/{id}` — `app/routes/v1/accounts.py`.
- **Design decision made during implementation, not previously spelled out**:
  the account creator becomes an *active* `billing_admin` immediately (not a
  pending invite they'd need to accept from themselves), and is subject to
  the same 24h age gate as any invited member — no creator carve-out, since
  the gate reads as a fraud-prevention mechanism (stop a
  create/abuse/get-banned/recreate loop) that only works if creation itself
  is gated too. New helper `new_genesis_member_doc()` in
  `app/billing_accounts.py` for this.
- `POST /v1/accounts` also enforces the exclusive-membership invariant
  against the caller (409 if they already belong to another account) — not
  explicit in the original ticket text, but required once account creation
  makes the caller an active member immediately.
- `DELETE` has the 409-while-workspaces-attached check and the member-subdoc
  cascade, as designed.
- **Security gap found and fixed post-implementation**: `GET
  /v1/accounts/{id}` initially had no membership check — any authenticated
  caller could read another account's name/tax_id/address by guessing an
  id. Fixed to require active membership (any role), 404 (not 403) for a
  non-member so account existence isn't distinguishable from non-existence.
- 15 tests in `tests/test_accounts_endpoints.py`.
- Depends on: BILL-1.

### BILL-3: Payment methods & payments endpoints — **done**
- `POST`/`GET`/`DELETE /v1/accounts/{id}/payment-methods`, `POST
  /v1/accounts/{id}/payments` — `app/routes/v1/payment_methods.py`.
- **Real Stripe SDK integration**, not stubbed: `PaymentMethod.retrieve()`
  verifies a token server-side before trusting it, `PaymentMethod.detach()`
  runs on replace/detach so the old method isn't orphaned on Stripe's side,
  `PaymentIntent.create(..., confirm=True, off_session=True)` performs a
  real charge. Deliberately no Stripe Customer object / subscription
  system — a PaymentIntent references a PaymentMethod id directly, keeping
  scope to "attach and remember." `stripe_customer_id` on the account doc
  is unused, left for a future ticket if one comes up.
- Any active member (any role) may manage payment methods — api-v2.md only
  restricts billing_admin for account PATCH/DELETE, not payment methods.
- `STRIPE_SECRET_KEY` plain env var, not routed through `app/secret_store.py`
  (that module's shape is date-keyed JWT signing key pairs — doesn't fit a
  single long-lived opaque API key).
- GET returns the raw `payment_method` dict or bare `null`; DELETE is `204`,
  idempotent. Stripe errors surface as `400` (invalid PM) or `402` (declined
  charge) — never a faked success.
- 13 tests in `tests/test_payment_methods_endpoints.py`.
- Depends on: BILL-1.

### BILL-4: Members endpoints — **done**
- `POST`/`GET /v1/accounts/{id}/members`, `POST .../{identity}/accept`,
  `DELETE .../{identity}`, `PATCH .../{identity}` — `app/routes/v1/members.py`.
- Enforces single-billing-account-membership; 7-day invite expiry (reset on
  re-invite); age-gate clock starts at `accept()`, stamped from the
  account's *current* `member_min_age_ms` read fresh at accept time, not
  from whatever was on the invite.
- Calls register.opteryx's `POST /invitations/email` (REG-2), forwarding the
  caller's raw JWT. `REGISTER_URL` env var, default
  `https://register.opteryx.app`, matching the fleet's `{SERVICE}_URL`
  convention. A network failure or non-202 response surfaces as `502` — not
  swallowed, since that means the invite genuinely wasn't dispatched. The
  already-written `pending` member doc is not rolled back on that failure;
  a retry just re-triggers the reset-the-clock branch, which is safe.
- **Self-removal allowed** without a billing_admin check (design doc was
  silent on this) — only removing *someone else* requires billing_admin.
- `accept_url` omitted from the register.opteryx call (no defined frontend
  accept-invite route to construct one from yet) — falls back to
  register.opteryx's own placeholder default. Close this once billing.opteryx
  or its frontend has a real accept-invite URL.
- 19 tests in `tests/test_members_endpoints.py`.
- Depends on: BILL-1, REG-2.

### BILL-5: Workspace resource — create + manage-listing — **done**
- `PUT /v1/workspaces/{name}`, `GET /v1/accounts/{id}/workspaces` —
  `app/routes/v1/workspaces.py`, helpers in `app/workspaces.py`.
- Create checks the existing `workspaces/{name}` doc before calling POL-2's
  genesis endpoint: matching doc + genesis `409` = idempotent success;
  differing doc = real `409`; no doc + genesis `409` = orphaned-policy
  conflict, workspace doc never written (avoids partial state).
- Manage-listing always constructs the `OpteryxCatalog` handle with
  `include_deleted=True` (one code path for active + deleted); a per-row
  catalog-read failure is logged and that row skipped rather than 500ing
  the whole listing.
- **Known gap, not a bug**: the pinned `opteryx-catalog==0.4.*` (installed:
  `0.4.73`) predates CAT-1/CAT-2 — `include_deleted` isn't a real
  constructor kwarg yet. Handled with a `TypeError` fallback to the old
  constructor signature, so this still works today; it just means every
  workspace reads as "active/unlocked" until the package is republished.
- 21 tests in `tests/test_workspaces_endpoints.py`.
- Depends on: BILL-1, POL-2, CAT-1, CAT-2.

### BILL-6: Workspace lifecycle — delete, restore — **done, but not yet functional in production**
- `DELETE /v1/workspaces/{name}`, `POST .../restore` — same file as BILL-5.
- Authorization lives here as designed (billing_admin for delete, owner for
  restore).
- **No lock/unlock endpoints.** Dropped: the lock is set and cleared in SQL
  against the workspace (`ALTER WORKSPACE <name> SET delete_protection TO
  OFF`), so billing.opteryx only reads the state — `DELETE` returns 423
  while it's held, and BILL-5's listing surfaces `locked_by`/`locked_at_ms`.
- **Returns `501` today, deliberately** — `soft_delete_workspace`/
  `restore_workspace` don't exist in the
  currently-installed `opteryx-catalog==0.4.73`. Code checks for the method
  before calling and raises `NotImplementedError` → `501`, rather than
  crashing with `AttributeError` or (worse) silently no-op'ing. **Action
  needed before this is real**: `opteryx-catalog` needs to publish a
  release containing CAT-1/CAT-2, and this repo's `pyproject.toml` pin needs
  bumping — no code changes required here when that happens, the fallback
  branches just become dead code.
- Depends on: BILL-5, CAT-2.

---

## `authenticate.opteryx`

### AUTH-1: JWT minting source change — **done**
- `create_access_token`/`create_user_access_token` in `app/core.py`: new
  `_lookup_billing_membership(identity)` helper (collection-group query,
  `status == "active"`, fails open to `None` on any Firestore error, same
  fail-open style as the existing policy-fetch call). Replaces the old
  `rec.get("billing_account") or sub/username` self-billing fallback
  entirely — `billing_account` is `null` for anyone with no active
  membership, full stop. Adds `billing_eligible_at` from the same row.
  `app/routes/user.py`'s `/me` needed no change to `billing_account` (it
  already just passed the claim through) but now also passes through
  `billing_eligible_at`.
- **Shared-vs-separate-GCP-project question resolved as shared**, with real
  evidence checked (not assumed): a fleet-wide `.env` with one
  `GCP_PROJECT_ID`, identical ambient-only `_detect_project()` logic in both
  this repo and billing.opteryx, and — the strongest evidence —
  authenticate.opteryx *already* reads a second Firestore database
  (`"catalogs"`) directly with no project override, direct precedent
  already living in this exact repo. No new `BILLING_PROJECT_ID`/client was
  needed. Still worth a final check against live Cloud Run/IAM config before
  shipping — the evidence is strong but repo-level, not a live `gcloud`
  inspection.
- **New requirement, not yet provisioned anywhere**: a Firestore composite
  index on the `members` collection group (`identity` ASC, `status` ASC) —
  same index billing.opteryx's own `find_existing_membership` already
  needs. Index config isn't checked into any repo in this fleet, so this is
  a manual GCP console/gcloud step before either service's queries work.
- 9 tests in `tests/test_billing_account_minting.py`.
- **Must deploy before REG-1** — see Cross-repo sequencing above.
- Depends on: BILL-1.

---

## `register.opteryx`

### REG-1: Remove day-0 `billing_account` write — **done**
- Both write sites removed from `app/routes/register.py`: the
  `billing_account` form parameter on self-service/admin client
  registration (confirmed via repo-wide grep it had no other callers, so
  dropped outright rather than kept-but-unused), and the
  `"billing_account": username` write on username-based registration
  (replaced with a short comment explaining the deliberate absence, so a
  future reader doesn't mistake it for a bug).
- Repo-wide grep confirmed nothing else reads or depends on the field.
- **Deployed after AUTH-1**, per the ordering constraint.
- Depends on: AUTH-1.

### REG-2: Billing-invite email endpoint — **done**, implemented in a background pass
- `POST /invitations/email` (no `/v1` prefix, matching this service's
  existing route style), Bearer-JWT-authenticated via new
  `app/auth/deps.py` (register.opteryx's first Bearer-JWT route — ported
  the JWKS/issuer/audience verification pattern from billing.opteryx/
  policy.opteryx, including the same `AUTH_URL`/`JWT_ISSUER`/
  `DATA_AUDIENCE` env vars — **not** this service's existing
  `AUTHENTICATE_URL`, which is used for something else; the issuer/audience
  has to agree across every service verifying the same authenticate.opteryx
  tokens).
- Request body — **BILL-4 needs to match this exactly**:
  ```json
  {
    "invitee_email": "invitee@example.com",   // required
    "account_id": "acct_123",                  // required
    "account_name": "Acme Corp",                // required
    "accept_url": "https://.../accept-invite"   // optional; omit only for
                                                 // early testing — BILL-4
                                                 // should pass this
                                                 // explicitly once its own
                                                 // accept-invite route
                                                 // exists, rather than
                                                 // relying on register.
                                                 // opteryx's placeholder
                                                 // default
  }
  ```
  Success: `202 {"message": "invitation email sent"}` — best-effort, same as
  the three existing senders (a MailerSend failure is logged but still
  returns 202, so this is *not* proof of delivery). `400` on missing
  required fields, `401` on missing/invalid/expired JWT.
- New `send_billing_invite_email` function in `app/email/mailersend.py`
  (the three existing senders were all purpose-built for other flows — this
  isn't a rename of one of them).
- Validates the forwarded JWT is signed/active and logs the `sub` claim for
  attribution; does **not** re-decide whether the invite is authorized —
  that already happened in billing.opteryx.
- 7 new tests in `tests/test_invitations_endpoint.py`, all passing;
  pre-existing unrelated test failures in `test_onboarding_endpoint.py`
  (real-GCP/Firestore dependency, fails in any sandboxed environment) were
  confirmed present before this change, not caused by it.
- Depends on: nothing (shipped independently; must land before BILL-4 is
  enabled in production).

---

## `policy.opteryx`

### POL-1: Age-gate check — **done**
- New `_check_age_gate(claims)` helper, wired into all four mutating
  handlers in `access.py`: `create_policy`, `update_policy`,
  `delete_policy`, and `create_genesis_policies` (POL-2). Read-only
  endpoints (`list_workspace_policies`, `get_policy`,
  `export_effective_permissions`) deliberately left ungated — the gate is
  fraud-prevention on create/mutate loops, not a reason to block a
  newly-joined member from viewing existing policies.
- Correctly treats `billing_eligible_at: null`/absent as "no membership,
  free plan" — not gated. Only a real timestamp still in the future is
  rejected (`400`, matching the existing blocked-status check's status
  code).
- `create_genesis_policies` included because billing.opteryx's workspace
  creation forwards the *original caller's* JWT to it (same `claims` shape
  as the other three) — workspace bootstrap is itself a billing-gated
  mutation, and this is where that protection actually lives today.
- 11 new tests, 89/89 total passing.
- Depends on: AUTH-1.

### POL-2: Genesis grant for explicit member list — **done**, implemented in a background pass
- **Corrected scope**: originally framed as "extend the existing
  genesis-grant pattern" (single caller becomes sole owner). Confirmed no
  such pattern exists in code anywhere in this fleet — `create_policy`
  unconditionally blocks self-grants, and nothing else creates an initial
  owner policy. Built as net-new instead.
- `POST /v1/access/workspace/{workspace}/genesis` in `access.py` — **BILL-5
  needs to call this exactly**:
  ```json
  // request: {"grants": [{"identity": "alice", "role": "owner"}, ...]}
  // response: {"policies": [...], "message": "..."}
  ```
  One policy document per `{identity, role}` pair, pattern `{workspace}.*`.
  Roles validated up front (before any writes, so a bad role partway
  through can't leave a half-bootstrapped workspace); reserved-pattern and
  wildcard-rule checks reused from existing validators. Deliberately skips
  the self-grant/conflict checks `create_policy` has — safe because of the
  next point.
- **409 if the workspace already has any policy document** — this is what
  makes skipping self-grant/conflict checks safe (a genuinely new workspace
  has no existing owner to protect) and prevents this endpoint being used
  as a backdoor owner-grant against an existing workspace. BILL-5 should
  expect and handle this 409 (it would indicate a retry against an
  already-bootstrapped workspace, not a new one).
- No active-status check on grantee identities (unlike `create_policy`) —
  this endpoint trusts the caller (billing.opteryx) to pass valid
  identities, consistent with treating this as a fully trusted bootstrap
  call.
- 7 new tests in `tests/test_access_policy_endpoints.py`, all passing
  (78/78 total, 71 pre-existing + 7 new).
- Called by billing.opteryx at workspace creation (BILL-5).
- Depends on: nothing.

---

## `xb500.opteryx`

### OPS-1: Workspace-sweep scheduled operation
- New operation alongside `app/operations/trigger_expiration.py`, invoking
  CAT-4's workspace sweep on the same scheduling infrastructure already
  used for dataset expiration — no new cron/scheduling plumbing needed.
- Depends on: CAT-3, CAT-4.

---

## Domain locking (`DOM-*`)

Tracked in [domain-locking.md](domain-locking.md), whose §12 holds the
tickets and their "Done" notes; summarised here so this list stays the index.

| Ticket | What | State |
| --- | --- | --- |
| DOM-1 – DOM-2 | Tests for the existing routes; transactions in the test double | done |
| DOM-3 – DOM-4 | Claim schema and policy; registry and transactional verify | done |
| DOM-5 | Daily DNS re-check, at-risk grace, lapse | done; scheduled through xb500 (`domain-reverification`) |
| DOM-6 – DOM-7 | The enforcement service; enforcement on at every membership write | done |
| DOM-8 | Auto-join (self-join, and at account creation) | done; needs a confirmed address (register `POST /v1/confirm-email/me`) |
| DOM-9 | Cross-organisation workspace grants | parked: a product question |
| DOM-10 | Affected users: list, grandfather, migrate | done |
| DOM-11 | Platform override for the lock | deferred |
| DOM-12 | Admin UI (web.opteryx Billing › Domains) | done |
| DOM-13 | Docs: user guides (docs.opteryx), API reference (`app/routes/v1/domain_docs.py`), [runbook](../runbooks/domain-locking.md) | done |

