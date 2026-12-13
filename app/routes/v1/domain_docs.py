"""Public API reference text for the domain-locking routes.

What the docs site's Control API page says about each endpoint. Kept apart from
the routes' own docstrings, which are written for whoever maintains the code
and cite the design document; these are written for whoever calls the API.
Each is spread into its route decorator: `@router.get(..., **LIST_DOMAINS)`.

Keep them true. They name status codes, error codes and limits, and a test
(`tests/test_domain_docs.py`) checks the ones it can against the code.
"""

from app.docs import docs_metadata

_ADMIN = (
    "Requires a **billing admin** of the account. Anyone else gets 404 "
    "`account not found` if they are not an active member, or 403 if they are "
    "a member without the role."
)

_CLAIM_FIELDS = """
A domain claim has:

| Field | Meaning |
| --- | --- |
| `domain` | The claimed domain, lowercased. |
| `status` | `pending` (not verified), `verified`, `at_risk` (the record has gone missing; grace period running) or `revoked` (released, or lapsed). |
| `verified`, `verified_at`, `claimed_at`, `claimed_by` | When and by whom. |
| `record_name`, `record_value` | The DNS TXT record to publish: name `opteryx-domain-verification.<domain>`, value fixed for this account and domain. |
| `auto_join` | New people with a confirmed address in the domain join this account as members. Default `false`. |
| `default_role` | Always `member`. |
| `allow_subdomains` | Whether addresses in subdomains are covered too. Default `false`. |
| `default_workspaces` | Workspaces people who auto-join are granted read access to. |
| `guest_allowlist` | Addresses exempt from the lock, and never auto-joined. |
| `contact_hint` | An address shown to people told they need an invite, or `null`. |
| `last_checked_at`, `check_failures` | The daily DNS re-check. |
| `at_risk_since`, `grace_ends_at` | Set while `at_risk`: when the record went missing, and when the claim lapses if it stays missing. |
| `revoked_at`, `revoked_by` | Set when `revoked`. `revoked_by` is `system:domain-reverification` for a claim that lapsed. |
"""

LIST_DOMAINS = docs_metadata(
    summary="List domains",
    description=f"""The domains this billing account has claimed, with their status and policy.

{_ADMIN}

Returns `{{"domains": [claim, ...], "count": n}}`.
{_CLAIM_FIELDS}
See [Managed email domains](https://docs.opteryx.app/docs/core-concepts/email-domains).""",
)

CLAIM_DOMAIN = docs_metadata(
    summary="Claim a domain",
    description=f"""Claim an email domain for this billing account, and get the DNS TXT record that proves you own it.

{_ADMIN}

Body: `{{"domain": "acme.com"}}`. The domain is lowercased; a trailing dot or leading `*.` is dropped.

Returns **201** with the claim, `status: "pending"`. Publish `record_name` / `record_value` as a TXT record, then call **Verify a domain**. A pending claim changes nothing for anyone.

Claiming is idempotent: claiming a domain this account already holds returns the existing claim unchanged, whatever its status.

| Status | `detail` | When |
| --- | --- | --- |
| 400 | `'<domain>' is not a valid domain name` | Not a domain. |
| 400 | `<domain> is a public email provider and cannot be claimed by an account` | Gmail, Outlook, iCloud, Yahoo, Proton and similar. |
| 409 | `domain_held_by_another_account` | Another billing account holds it. An unverified claim elsewhere does not block you. |
| 504 | `dependent service unavailable: firestore` | Retry. |""",
)

VERIFY_DOMAIN = docs_metadata(
    summary="Verify a domain",
    description=f"""Look up the domain's TXT record and, if it matches, verify the claim. From then on, people with an address in the domain can only be added to this billing account.

{_ADMIN}

No body. The lookup is of `opteryx-domain-verification.<domain>`, and any one TXT string there must equal `record_value` exactly. Other records at that name are ignored.

Returns **200** with the claim. On a first verification it also carries `affected_users`: `{{"count": n, "sample": [{{"identity", "email"}}, ...]}}` (at most five), the people with an address in the domain who already belong to other billing accounts - see **List affected people**. Verifying a claim that is already verified returns it unchanged, with no lookup.

On an `at_risk` claim this is how you recover it: if the record is back, the claim returns to `verified`, its grace period ends, and auto-join resumes. A `revoked` claim can be verified again from scratch.

A lookup that failed and a record that is missing are different errors, on purpose: the first means wait and retry, the second means go and publish the record. Both carry `record_name` and `record_value`.

| Status | `error` | When |
| --- | --- | --- |
| 400 | `dns_lookup_failed` | The lookup itself failed. If you have just published the record, DNS may not have propagated yet. |
| 400 | `record_not_found` | The lookup worked, but no TXT record matched - including when there is no record at the name at all. `records_found` says how many TXT records were there. |
| 404 | | `domain has not been claimed` |
| 409 | `domain_held_by_another_account` | Another account verified it first. |
| 503 | `contended` | Another request was changing this domain at the same moment. Retry. |
| 504 | | Retry. |""",
)

UPDATE_POLICY = docs_metadata(
    summary="Update a domain's policy",
    description=f"""Set what a verified domain enforces. Every field is optional; send only what you change.

{_ADMIN} The claim must be `verified` or `at_risk`; anything else is 409 `claim_not_verified`.

| Field | Type | Rules |
| --- | --- | --- |
| `auto_join` | boolean | People who sign in with a **confirmed** address in the domain may join this account as members (`POST /v1/domains/self-join`, or `POST /v1/accounts`). Paused automatically while the claim is `at_risk`. |
| `allow_subdomains` | boolean | Cover addresses in subdomains, such as `eu.acme.com`. A more specific claim on a subdomain takes precedence. |
| `default_role` | string | Only `member`. Promote people individually once they have joined. |
| `default_workspaces` | array of strings | Workspace names, at most 20. People who auto-join get read access to each. A workspace not billed to this account is skipped at join time. |
| `guest_allowlist` | array of strings | Exempt addresses, at most 500, each in the domain or a subdomain of it. They are not locked and never auto-joined. Addresses are normalised: lowercased, `+tags` removed. |
| `contact_hint` | string or null | An email address shown to people told they need an invite. `null` or `""` clears it. |

Returns **200** with the claim. A request that changes nothing writes nothing.

| Status | `error` | When |
| --- | --- | --- |
| 400 | `invalid_policy` | A field is invalid. The body names the `field` and says why, e.g. `at most 20 default workspaces`. Fields other than `contact_hint` cannot be `null`. |
| 404 | | `domain has not been claimed` |
| 409 | `claim_not_verified` | Verify the domain first. |
| 422 | | Wrong type, or a field that does not exist. |""",
)

RELEASE_DOMAIN = docs_metadata(
    summary="Remove a domain",
    description=f"""Remove a domain from this billing account. The lock lifts at once: people with an address in it can be added to other billing accounts again, and auto-join stops. Nobody is removed from this account.

{_ADMIN}

No body. A verified or at-risk claim is kept as `status: "revoked"` (shown as *Lapsed*), so its history stays readable; a pending claim is deleted. Removing a claim that is already revoked changes nothing - unless you pass **`?clear=true`**, which deletes it from the list.

Returns **200** `{{"domain", "released": true, "revoked": <whether the claim is still kept>}}`. To lock the domain again, verify it again - the DNS record is the same. A revoked claim verified again **brings its previous policy back (including `auto_join`)**; a cleared one starts fresh.

| Status | `detail` |
| --- | --- |
| 404 | `domain not found` |
| 503 | `contended` - retry. |""",
)

LIST_AFFECTED = docs_metadata(
    summary="List affected people",
    description=f"""People who belong to **other** billing accounts and have an address this verified domain covers. Verifying a domain does not move them; this is the list to decide from.

{_ADMIN} The claim must be `verified` or `at_risk` (409 `claim_not_verified` otherwise).

Returns `{{"count": n, "users": [...]}}`. Each entry has `identity`, `email`, the `account_id` and `account_name` they are in, their `role` and `status` there, `added_at`, and:

| Field | Meaning |
| --- | --- |
| `grandfathered` | You have chosen to leave them where they are. |
| `migratable` | Whether they can be moved to this account now. |
| `blockers` | Why not: `email_not_confirmed` (the address is not proven theirs), `sole_billing_admin` (their account would be left with no billing admin), `service_account_contact` (they are the contact for a service account there). |
| `leaves_account_empty`, `account_workspaces` | Moving them would leave their account with nobody in it, and these workspaces with nobody to manage them. |

Exempt addresses (`guest_allowlist`) and service accounts are not listed.""",
)

ACT_ON_AFFECTED = docs_metadata(
    summary="Move or leave an affected person",
    description=f"""Decide what happens to one person from **List affected people**.

{_ADMIN}

Body: `{{"action": "migrate"}}` or `{{"action": "grandfather"}}`.

- **`migrate`** moves them: they leave their current billing account and join this one as a `member`, with read access to the domain's default workspaces. Their grants on the old account's workspaces are not touched. Returns `{{"identity", "action", "from_account_id", "to_account_id", "workspaces"}}`.
- **`grandfather`** leaves them where they are, and marks them as decided.

| Status | `error` / `detail` | When |
| --- | --- | --- |
| 400 | `invalid_role` | `role`, if sent, must be `member`. |
| 404 | `not an affected user of this claim` | |
| 409 | `not_migratable` | Carries the `blockers` to resolve first. |
| 409 | `already a member of this account` | |
| 409 | `their membership changed while this was being decided; reload and try again` | |
| 503 | `contended` | Retry. |""",
)

_DENIALS = """
When the lock refuses something, the `detail` is `{"error": <code>, "message": <text>}`. It never names the account that holds the domain.

| Status | `error` | Meaning |
| --- | --- | --- |
| 409 | `domain_locked` | The domain is managed by an organisation and you need its invite. Carries `contact` if the organisation set one. |
| 409 | `conflicting_claims` | Your addresses are in domains managed by more than one organisation. Contact support. |
| 409 | `email_unusable` | No usable email address on your sign-in. |
| 504 | `claim_unavailable` | The lock could not be checked just now. Retry. |
"""

SELF_JOIN = docs_metadata(
    summary="Join your organisation",
    description=f"""Join the billing account that manages your email domain, if it allows people to join without an invite. Acts on the caller's own token; no body.

You can join when the domain's claim is verified (not at risk), the organisation has turned on `auto_join`, you have **confirmed** an address in the domain, and you don't already belong to a billing account. You join as a `member`, with read access to the domain's default workspaces.

| Status | Body | When |
| --- | --- | --- |
| 200 | `{{"account_id", "role", "workspaces"}}` | Joined. |
| 204 | | No organisation manages your domain, or your address is exempt. |
| 403 | `email_not_confirmed` | Confirm your address first (register.opteryx `POST /v1/confirm-email/me`). |
| 409 | `domain_locked` | Managed, but the organisation adds people by invite only. |
| 409 | `already has an active or pending membership on a billing account` | Self-join never moves anyone. |
{_DENIALS}
`GET /v1/domains/me` says in advance which of these applies.""",
)

MY_DOMAIN = docs_metadata(
    summary="Your domain status",
    description="""Where the caller stands with their email domain, so an app can say it before anything is refused. About the caller's own addresses only; it never names the account that holds the domain.

Returns `{"state", "domain", "email", "contact", "member", "same_account"}`:

| `state` | Meaning |
| --- | --- |
| `unmanaged` | No organisation manages your domain, or your address is exempt. |
| `joinable` | You can join now: `POST /v1/domains/self-join`. |
| `confirm_email` | You could join once `email` - one of your own unconfirmed addresses in the domain - is confirmed. |
| `invite_only` | Managed, but you need an invite (auto-join is off, or paused while the claim is at risk). |
| `conflicting_claims` | Your addresses are in domains managed by more than one organisation. |
| `email_unusable` | No usable email address on record. |

`domain` is the managed domain; `contact` the address the organisation gave for questions, if any; `member` whether you already belong to a billing account; `same_account` whether that is the one managing your domain.

504 `claim_unavailable` if it could not be checked just now.""",
)

LOOKUP_DOMAIN = docs_metadata(
    summary="Look up an address",
    description="""Whether an email address is in a domain an organisation manages - for sign-up and invite forms to say so before a request is refused.

Query: `email` (at most 254 characters). Returns booleans only, never the holding account:

| Field | Meaning |
| --- | --- |
| `locked` | The address can only be added to the organisation's billing account. |
| `auto_join` | Its holder would let the person join without an invite right now. |
| `same_account` | The organisation's billing account is your own. |

An exempt address is reported as not locked.

| Status | `detail` |
| --- | --- |
| 400 | `not an email address` |
| 429 | `too many lookups; try again shortly` - about 30 a minute per caller (counted per server), with `Retry-After`. |
| 504 | `claim_unavailable` - retry. |""",
)


# --- Routes elsewhere whose behaviour the lock changes ----------------------

CREATE_ACCOUNT = docs_metadata(
    description=f"""Create a billing account. The caller becomes its first `billing_admin`, active at once.

**If an organisation manages your email domain**, you can't create an account of your own:

- If it lets people join without an invite and you have confirmed your address, you are **joined to its account** instead, as a `member`. The response is then **200** with that account, not 201.
- Otherwise the request is refused, with the codes below. `GET /v1/domains/me` says in advance which applies.

409 `Caller already belongs to a billing account` if you are already in one.
{_DENIALS.rstrip()}""",
)

INVITE_MEMBER = docs_metadata(
    description="""Invite someone to this billing account. Billing admins only.

409 if they already belong to, or have a pending invite on, another billing account. Re-inviting someone still pending on this account restarts their 7-day window.

The invitee is emailed, and notified in Studio (an `action` notification opening Billing, which expires with the invite and is dismissed when it is accepted, declined or withdrawn). They see it with `GET /v1/invitations/me`.

**If the invitee's email domain is managed by another organisation**, they can only be added to that organisation's billing account, and the invite is refused with 409 `domain_locked` - no email is sent. Their organisation's administrators must invite them. The refusal never names that organisation. `GET /v1/domains/lookup` checks an address before inviting.""",
)

ACCEPT_INVITE = docs_metadata(
    description="""Accept your pending invite to this billing account.

**If your email domain is managed by a different organisation**, accepting is refused with 409 `domain_locked`: your addresses tie you to that organisation's billing account.""",
)

MY_INVITATION = docs_metadata(
    summary="Your pending invite",
    description="""Your pending invite to a billing account, if you have one. Always **200**.

`{"invitation": null}` when there is none. Otherwise:

| Field | |
|---|---|
| `identity` | You - the `{identity}` in the accept and decline paths. |
| `account_id`, `account_name` | The billing account inviting you. |
| `role` | `member` or `billing_admin`. |
| `invited_by` | Who sent it. |
| `expires_at`, `expired` | Invites last 7 days. An expired invite still counts as your membership until you decline it. |
| `blocked` | `null`, or why accepting would be refused - `{"error": "domain_locked", "message", "contact"}` when your email domain is managed by a different organisation. Decline it instead. |

Accept with `POST /v1/accounts/{account_id}/members/{your identity}/accept`; decline with `DELETE /v1/accounts/{account_id}/members/{your identity}`. While an invite is pending you can't create a billing account or join your organisation's.""",
)
