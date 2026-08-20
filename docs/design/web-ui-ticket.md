# web.opteryx — billing click-ops UI

For an agent working in `/Users/justin/Nextcloud/web.opteryx`. This is a
standalone ticket, not part of `implementation-tickets.md`'s repo set — it
depends on the billing.opteryx API built there
([api-v2.md](api-v2.md), [implementation-tickets.md](implementation-tickets.md)) but is a separate piece of work in a
different repo with its own conventions.

## What this is

Give users a UI to do billing-account maintenance by clicking buttons
instead of calling `billing.opteryx`'s API directly: create/view a billing
account, manage its members, attach a payment method, and manage the
soft-delete lifecycle of workspaces under it. All the backend
endpoints this needs already exist and are tested — see the endpoint list
below, taken directly from the built routes, not from the design doc's
earlier draft (a couple of details were settled or changed during
implementation).

## Ground truth: this codebase has no JS framework

Checked before writing this, because assuming React/Vue and being wrong
would make the whole ticket useless. `web.opteryx` is a **plain multi-page
HTML/CSS/vanilla-JS app**, no bundler, no `package.json`. Pages are large
standalone `.html` files under `static/app/` with embedded `<style>`/
`<script>`, served as static files. Don't introduce a framework or build
step for this — follow the existing pattern.

## Where this goes

There's already a **stub** for this: `static/app/settings.html`'s Billing
tab (`#section-billing`, nav button `data-section="billing"`) currently
shows a hardcoded "Plan: Free" row and an "Add payment method" button whose
click handler is a bare `alert("...Not yet implemented")` with a comment
explaining there was no billing API to call yet. That comment is now
false — replace the stub, don't add a second billing surface next to it.

Given how much surface area this actually is (account, members, payment
method, workspace lifecycle), consider whether it still fits as one
settings tab or needs to be split into its own page — `static/app/
permissions.html` (the workspace/access-management page) is the precedent
for "this outgrew being embedded in settings, it's its own page now."
Recommendation: keep account details + payment method in the `settings.html`
Billing tab (small, single-account-scoped, fits the existing shape), but put
**members management** and **workspace lifecycle actions** in
`permissions.html` instead, since that page already lists the user's
workspaces and already has the closest UX precedent (see below) — don't
build a third place for workspace-related actions to live.

## Patterns to follow (with exact files to copy from)

- **API client**: `static/js/access-list.js`'s `createClient({ baseURL,
  workspace })` — a thin factory over `new APIAdapter("policy", {
  baseURL })` (from `static/vendor/pulsar/api_adapter.js`). Write a
  `billing-client.js` following the identical shape:
  `new APIAdapter("billing", { baseURL: OPTERYX_CONFIG.BILLING_BASE_URL })`.
  You get auth-header attachment and 401-refresh-and-retry for free from
  `APIAdapter` — don't hand-roll token handling.
- **Config**: add `BILLING_BASE_URL` to the `DEFAULT_OPTERYX_CONFIG` object
  in every page that needs it (see `permissions.html`'s
  `POLICY_BASE_URL`/`AUTH_BASE_URL` for the pattern) — this gets overridden
  at deploy time by the injected `window.OPTERYX_CONFIG` from `/config.js`,
  same as every other service URL.
- **Forms**: `permissions.html`'s `#grant-form` (`.token-form-box`,
  `.form-stack`, `.field`) — text input + radio groups + a live preview of
  what will be submitted (`#grant-scope-preview`) + inline
  `.error-bar.hidden` for validation/API errors + Submit/Cancel pair
  (`.action-row`). Use this shape for the "create account," "invite
  member," and "attach payment method" forms.
- **Lists**: `access-list.js`'s `renderWorkspaceGroups()` (grouped rows,
  role badges via `.role-badge.reader/.writer/.owner`) for the members list
  — a billing member list is structurally the same shape (identity + role +
  status + an action), reuse the visual pattern even if you don't reuse the
  code directly (it's workspace-ACL-specific, not billing-specific).
- **Destructive actions — use the modal, not the other one**: this
  codebase has two competing patterns and only one is correct to copy.
  `.modal-overlay`/`.modal-box` (`#revoke-access-modal` in `permissions.html`,
  `#delete-modal` in `manage-dataset.html`) — title, description naming the
  specific target, inline error-bar, Cancel + `.btn.btn-danger` Confirm —
  **is** the pattern to use for deactivating an account, removing a member,
  and deleting a workspace. `settings.html`'s existing
  "Delete Account" handler (chained `confirm()`/`confirm()`/`prompt()`
  asking the user to type "DELETE") is an explicit placeholder with a `//
  TODO` comment — do not copy that pattern, replace it with the modal
  pattern too if you touch that code path.
- **Success feedback — known gap, decide explicitly**: there is no
  toast/notification component in this codebase. The existing convention
  for a successful action is just closing the form/modal and silently
  reloading the underlying list (`closeGrantForm(); await loadPolicies();`).
  That's fine for most of this ticket's actions. It's a worse fit for
  "invite sent" (nothing visibly changes in the UI right after, since the
  invitee isn't in the active-members list yet) — either accept a
  brief text confirmation inline near the form ("Invite sent to
  alice@example.com") in the same spot the error-bar would appear, or scope
  in a minimal toast component if you think it's warranted. Don't silently
  do nothing on success.

## API surface to build against

All of this is real, tested, and working in `billing.opteryx` today — see
`app/routes/v1/accounts.py`, `members.py`, `payment_methods.py`,
`workspaces.py` in that repo if you need to check exact response shapes.
One caveat flagged below (workspace delete/restore, and the lock's absence
from this API).

**Accounts**
| | |
|---|---|
| `POST /v1/accounts` | `{name, tax_id?, address?}` → account. Caller becomes an **active** `billing_admin` immediately — not a pending invite. |
| `GET /v1/accounts` | List (0 or 1 in practice — a user belongs to at most one account). Use this to decide whether to show the "create an account" empty state or the account's details. |
| `GET /v1/accounts/{id}` | Read. 404 if caller isn't an active member (not just for accounts that don't exist — same response either way, by design). |
| `PATCH /v1/accounts/{id}` | `{name?, tax_id?, address?, member_min_age_ms?}` — `billing_admin` only. |
| `DELETE /v1/accounts/{id}` | `billing_admin` only. **409 if any workspace still references this account** — surface that error message directly, don't just show a generic failure; the user needs to know to delete/reassign workspaces first. |

**Members** — `/v1/accounts/{id}/members`
| | |
|---|---|
| `POST` | `{identity_or_email, role: "billing_admin"\|"member"}` — `billing_admin` only. 409 if the invitee already belongs to another account elsewhere — surface that message. Re-inviting a still-pending identity is fine (resets their invite clock), no need to block it client-side. |
| `GET` | List. Any active member can see this. Shows both active members and still-pending invites — the UI should visually distinguish `status: pending` rows (e.g. muted/italic + "Invited" badge) from `active` ones, and pending rows won't have `role` actions available the way active ones do. |
| `POST /{identity}/accept` | Caller must be authenticated as `identity` — i.e. this is the "accept my own invite" action, only relevant to the invitee, likely reached via a link from the invite email rather than a button in this list. |
| `DELETE /{identity}` | `billing_admin` required to remove *someone else*; a member can remove themselves (leave) without that requirement — show a "Leave" action for the caller's own row, "Remove" for others (only if caller is billing_admin). |
| `PATCH /{identity}` | `{role}` — `billing_admin` only. |

**Payment method** — `/v1/accounts/{id}/payment-methods` (single slot, not a list — attaching replaces whatever's there)
| | |
|---|---|
| `POST` | `{stripe_payment_method_id, brand, last4}`. **Any active member**, not just billing_admin. |
| `GET` | Returns the attached method or `null`. |
| `DELETE` | Detach. `204`, idempotent. |

**This one needs real Stripe.js integration, not just an API call** — the
backend never accepts raw card data (PCI scope), so the form needs to load
Stripe.js/Elements client-side, collect card details into a Stripe Element,
call Stripe's tokenization to get a `payment_method` id plus its
`brand`/`last4`, and *only then* POST that id/brand/last4 to the endpoint
above. This is genuinely new frontend infrastructure (no existing Stripe
integration anywhere in this codebase) — budget real time for it, it's not
"add a form field."

**`POST /v1/accounts/{id}/payments`** (ad hoc charge) is deliberately
**out of scope** for this ticket — it's an administrative/billing action,
not a self-service click-ops flow a typical user needs a button for. Leave
it out rather than building a UI for it speculatively.

**Workspaces**
| | |
|---|---|
| `PUT /v1/workspaces/{name}` | `{billing_account, members: [{identity, role}]}`. Idempotent — same body twice succeeds both times, a differing body against an existing name is a real conflict. `billing_admin` on `billing_account` required. **This is the "add user, add role" step from the original design conversation** — check whether a "create workspace" UI exists anywhere in this codebase at all before building this form; if it doesn't exist yet, this ticket needs to design it from scratch (name input + a repeatable identity+role row list, `owner`/`admin`/`writer`/`reader` per api-v2.md's roles — mirror `permissions.html`'s existing role-radio-group for the role picker). |
| `GET /v1/accounts/{id}/workspaces` | The manage-listing — put this in `permissions.html`'s existing workspace nav/list area. Shows active workspaces to any member; shows soft-deleted-but-in-grace-period workspaces *only* to that workspace's owners, specifically so they can restore it — render those distinctly (e.g. a "Deleted — restorable until [time]" badge + Restore button, no other actions available on that row). |
| `DELETE /v1/workspaces/{name}` | `billing_admin` on the account, blocked (423) while locked. |
| `POST /v1/workspaces/{name}/restore` | Workspace owner only, only reachable from the manage-listing's deleted-row Restore button (see above) since that's the only place a deleted workspace is visible at all. |

**There is no lock/unlock endpoint — don't build UI for setting or clearing
it.** The lock is a workspace property, set and cleared in SQL against the
workspace (`ALTER WORKSPACE <name> SET delete_protection TO OFF`), so it's
read-only as far as this UI is concerned: show the lock state on the
manage-listing row (`locked_by`/`locked_at_ms`), and when a `DELETE` comes
back `423`, explain that the workspace has delete protection on and name the
SQL statement that turns it off rather than showing a generic error or a
button that can't work.

**Known backend gap, not a frontend bug**: `DELETE` and `restore` currently
return `501 Not Implemented` in the deployed backend — the underlying
library capability they depend on hasn't been published to a package
registry yet (tracked in `implementation-tickets.md`'s BILL-6 entry).
**Build the UI for both anyway** — buttons, forms — calling the real
endpoints as documented above. It'll start working with zero frontend
changes once that backend dependency ships. Don't build around the 501 (no
"coming soon" placeholder) — that's a temporary backend state, not a
permanent UI decision.

## UX detail worth getting right: the 24h age gate

A newly created account (and any newly accepted invite) is subject to a
24-hour gate before that identity can create/modify workspaces — this
isn't a bug if a brand-new billing_admin tries to create a workspace right
after creating their account and gets rejected. Surface this proactively
rather than letting it appear as a confusing failure: right after account
creation (and possibly on the account page generally, while under the
gate), show something like "Your account was just created — workspace
creation and other admin actions unlock in ~24 hours." The API doesn't
currently return the exact unlock timestamp in a client-friendly way in
every response — check what's actually available (the JWT's
`billing_eligible_at` claim, minted by `authenticate.opteryx`, is the
authoritative source) rather than guessing at a display format.

## Explicitly out of scope

- `POST /v1/accounts/{id}/payments` (ad hoc charge) — see above.
- Invoice history / billing usage charts — `settings.html` already has a
  working usage/cost chart sourced from OData views; this ticket is about
  account/member/payment-method/workspace management, not duplicating that.
- Anything involving `opteryx-catalog`'s dataset/collection-level
  lock (mentioned in the backend design docs as a further-future extension)
  — not built on the backend yet, nothing to wire up here.
