# Implementation notes — rate cards, allowances and billing rollups

Handoff brief for whoever implements [rate-cards.md](rate-cards.md). Records the
commercial decisions settled on 2026-08-14 and, more importantly, the three
places where the design as written will produce **wrong charges** if implemented
literally.

> **Merged — read [rate-cards.md](rate-cards.md) instead.** Everything below has
> been folded into that document, which is now self-contained and current: the
> 5× account allowance and the two standard cards, `allowance_basis`,
> `on_exceed`, `usage_hourly`, the AI/BYOK decision, and the four-way acceptance
> test. Two docs with a precedence rule is the drift that made the flight-door
> leak possible; this file is kept only as the record of what was decided on
> 2026-08-14 and by which route.
>
> Three corrections were made while merging — see [What changed on
> merge](#what-changed-on-merge) at the foot of this file.
>
> **Superseded since: `data_processed` is now £0.004 per GB (£4/TB), not
> £0.001.** The £0.001 figure below and the instruction "prices are unchanged,
> do not restate them" were true on 2026-08-14 and are not true now. This file
> is not being rewritten — it is the record of what was decided that day.
> [rate-cards.md](rate-cards.md) carries the current prices and the reasoning.
>
> **Also superseded: the 10p query rounding is not an overcharge.** This file
> says the historical gap is "money customers were overcharged" and should be
> quantified before fixing. There are no billed customers and nothing has ever
> been invoiced, so no money moved and none is owed — do not go looking for
> refunds. It is a bug to fix before the first invoice, nothing more.

Read [rate-cards.md](rate-cards.md) first for the data model and the rationale.
This document only records what changed and what to watch for.

The public [cost model page](https://docs.opteryx.app/docs/core-concepts/cost-model)
has already been updated to match. It is the customer-facing commitment — the
implementation follows it, not the other way round.

## The settled numbers

Every allowance is **daily** and unused allowance is **not carried forward**.
Usage is assessed day by day, never pooled across a month.

| Meter | Base (no billing account) | Billing account configured | Unit price |
|---|---|---|---|
| `query_execution` | 100 per day | 500 per day | £0.0001 per query |
| `data_storage` | 5 GB threshold per hourly sample | 25 GB threshold per hourly sample | £0.00003 per GB-hour |
| `data_processed` | 0.167 GB per day | 0.835 GB per day | £0.001 per GB |

`0.167` is `5 ÷ 30`, rounded up so no month is short-changed against the /30
basis. Monthly figures anywhere are illustrations on a 720-hour month; nothing
in the arithmetic is denominated in months, so 28/29/31-day months never need
reconciling.

Prices are unchanged from what is live today. Do not restate them.

**No longer true for `data_processed`, which is now £0.004/GB** — the table
above is the 2026-08-14 position, kept as a record. See
[rate-cards.md](rate-cards.md).

---

## Trap 1 — the generic allowance formula is wrong for storage

**This is the one that matters.** [rate-cards.md](rate-cards.md) proposes a single
expression for every meter:

```sql
GREATEST(u.units - r.included_units, 0) AS billable_units
```

For storage this is not slightly off, it is a different calculation. `units` for
storage is **GB-hours accumulated over the day**; `included_units` is a **GB
threshold applied to each hourly sample**. They are different dimensions, and
subtracting one from the other is meaningless.

Worked example — an account holding a constant 4 GB, all day, every day:

| | Result |
|---|---|
| Correct | every hourly sample is under 5 GB → **0 billable GB-hours → £0** |
| Generic formula | 4 GB × 24 h = 96 GB-hours; 96 − 5 = **91 billable GB-hours → charged** |

An account comfortably inside the free tier gets an invoice. The existing
materialized view gets this right and must not be regressed:

```sql
SUM(CASE WHEN gb_at_hour > 5 THEN gb_at_hour - 5 ELSE 0 END)
```

**The threshold has to be applied while hourly grain still exists.** Once
`usage_daily` has aggregated to a day, the information is gone — per-sample
excess cannot be recovered from a daily total. This is a data-model constraint,
not a SQL detail.

Two ways out:

- **(a) Keep hourly grain for storage — recommended.** Add
  `platform.billing.usage_hourly` carrying storage only; apply the threshold per
  sample in `charges_daily`, then sum. Preserves the design's principle that
  usage relations carry quantities with no allowance applied.
- **(b) Apply the threshold in the usage rollup** and store billable GB-hours in
  `usage_daily`. Fewer relations, but it bakes the allowance into the usage
  layer and couples usage to the card — which is the coupling the whole design
  exists to remove.

Either way, `charges_daily` **cannot use one generic `GREATEST` across all
meters**. The card needs to declare which basis applies — suggest an
`allowance_basis` column on `rate_card`: `daily_total` (queries, processed) or
`per_sample` (storage).

Note [rate-cards.md](rate-cards.md) already half-spotted this: `included_unit`
exists precisely because storage's allowance unit differs from its price unit
("USUALLY equal to `unit`, but not for storage"). The column records the
mismatch; nothing acts on it. Make something act on it.

## Trap 2 — how the 5× gets resolved

A configured billing account receives five times the base allowance on every
meter. It is a **flat multiple** and does not vary with the number of users.

**Do not seed a row in `account_rate_card` per paying customer.** That table is
specified to hold only negotiated deviations and to be empty at launch; filling
it with a row for every customer on standard terms defeats the reason it exists.

Recommended: two standard cards, chosen by whether billing is configured.

- `standard-individual` — base figures
- `standard-account` — 5× figures

The default in the resolution join becomes conditional rather than a literal:

```sql
COALESCE(
    a.rate_card_id,
    CASE WHEN acct.billing_configured THEN 'standard-account'
         ELSE 'standard-individual' END
)
```

This needs a `billing_configured` flag visible to SQL. The Firestore → datalake
export already planned for `account_rate_card` (modelled on
`extract_firestore_auth_clients.py`) should carry it — the rollup cannot join to
Firestore, and this is the same lesson the design already learned once for
`rate_card_id`.

**Both** standard cards need gap-free effective ranges. The inner join on the
card is deliberately not a left join, so an uncovered day silently drops rows.
Worth a scheduled assertion, and now there are two cards to assert over.

## Trap 3 — blocked is not the same as free

An account with no billing configured is **capped and blocked**, not billed.
That is published customer-facing behaviour. The rate card as designed cannot
express it: a zero `unit_price` means "free forever", not "refuse further usage".

Add an `on_exceed` column: `bill` | `block`.

**The enforcement point is not the billing pipeline.** Blocking happens in the
request path and needs a live count; `usage_daily` is an hourly-refreshed
materialized view and would be up to an hour stale — long enough to overshoot
badly. Wherever the cap is enforced today, it stays there. The card records the
intent so the two can be reconciled; it does not become the enforcement
mechanism.

---

## Fix in the same change: the query meter overcharges

Independent of this design, and a live discrepancy against published terms.

```sql
CEILING((billable_queries / 1000) * 0.1, 1)   -- rounds to the nearest 10p
```

A customer owing £0.04 in query charges is billed £0.10. The published terms are
*"usage is rounded up to the next whole unit"* then *"charges are rounded up to
the nearest penny"* — which is what storage and processed already do.

```sql
CEILING(CEILING(billable_queries) * 0.0001, 2)
```

Quantify the historical gap before fixing it. That number is money customers
were overcharged, and it should be known deliberately rather than discovered.

## AI is out of scope entirely

**Decided: all AI features are bring-your-own-key.** No house provider, no house
key for inference, no AI allowance, no AI meter, no AI charge.

- **Do not create an `ai_tokens` meter**, and do not create zero-priced
  `CONVERSATION_TURN` / `SQL_DESCRIBED` / `DATASET_DESCRIBED` rows.
  [rate-cards.md](rate-cards.md) proposes all of these — that section is
  superseded, ignore it.
- The `standard` cards are **three meters, not four**.
- `opteryx.ops.ai_usage_billing` is a retirement candidate, not something to
  port. With no house provider it can never receive another row.
- The `identity`-vs-`billing_account` attribution bug listed as an open item is
  **closed as moot**: no AI event is ever written, so nothing misattributes.
- The public cost model page does not mention AI, and should not start.

## Unchanged from rate-cards.md

Carry these through as written:

- Effective dating; no price proration (each day priced at the rate in force)
- Currency as a column, GBP the only value
- `charges_daily` carries the inputs to its own arithmetic, not just the answer
- Invoices frozen on issue — not a view over `charges_daily`
- The `platform.billing.*` / `platform.pricing.*` split and its visibility rules
- **Refresh identity**: `ALTER MATERIALIZED VIEW … OWNER TO federator` on every
  new relation. A refresh running as an account-scoped identity bakes one
  account's rows into a shared table. This is a known trap, not a hypothetical.
- Consolidate the refresh triggers. Four rollups currently fire four full
  recomputes on every hourly commit to `opteryx.ops.billing`; adding more
  without consolidating makes it worse.

## Acceptance test

Compare `charges_daily` against full history, per account per day, split four
ways:

1. **`query_count_billing`** — must match *once the 10p rounding is fixed*.
   Before that, expect `charges_daily` lower on every non-zero day; that gap is
   the overcharge.
2. **`storage_billing`** — must match **exactly**. The daily rule is a
   restatement of what this view already does, not a change to it. If it does
   not match, the per-sample threshold has been lost — see Trap 1.
3. **`processed_billing`** — **will not match, by design.** Monthly pooling is
   replaced by a daily allowance. Report the per-account difference rather than
   asserting equality; that number is what the daily rule costs or earns against
   what customers have actually been getting.
4. **New case for Trap 1** — an account holding a constant 4 GB must produce a
   £0 storage charge. One assertion, catches the most likely and most damaging
   regression.

## Still open

- Whether `SQL_DESCRIBED` / `DATASET_DESCRIBED` stay metered at all now that
  describes are BYOK-only and cost nothing to serve.
- `per_units` divisor on the card vs fractional unit prices — £0.0001 per query
  invites rounding drift.
- Gap/overlap assertion covering **both** standard cards.
- Who may read `platform.pricing.rate_card` — admin-only, or public for the
  standard cards.
- Retirement plan for the four `opteryx.ops.*_billing` rollups.

---

## What changed on merge

Three claims above did not survive checking against the code.

**1. The AI attribution bug was dormant, not moot — and is now handed off.**
This document closed it on the grounds that "no AI event is ever written". That
was true only once the shared default provider was gone, and it was not gone:
`agent.opteryx`'s `_bill()` skips billing when `get_request_provider()` returns
non-None — the *request-scoped override*, i.e. BYOK — while the service-default
provider (`_default_provider`, "the shared service-default provider initialised
at startup (the free tier)") still served requests and still wrote events with
`identity` in the `billing_account` field.

**Superseded 2026-08-14:** AI is no longer a billing concern at all and is
being sorted separately. The attribution question, the default provider and the
retirement of `opteryx.ops.ai_usage_billing` are owned outside this design and
have been removed from its open items. Nothing in the rate card model depends
on how any of it lands.

**2. `billing_configured` should not be a new flag.**
`effective_plan(account_id, account)` in `app/billing_accounts.py` is already
the authority on whether an account is on a paying footing, resolving the
payment-method rule and the house exemption; api-v2.md is explicit that reading
`account.plan` directly is wrong. A second boolean with its own semantics is a
second answer to the same question, free to drift — and drift here shows up as
allowance sizes, which is money. Renamed `is_billed` and **defined as
`effective_plan(...) != 'free'`**, computed by the exporter using that function.

**3. The house account needs a deliberate answer.** `effective_plan` returns
`house` for account `opteryx`, which is `!= 'free'` and therefore resolves to
`standard-account` under the conditional default — accruing charges nobody
invoices. Not wrong, but it should be chosen rather than fall out of a `!=`.
Added to Open items.

One addition: the acceptance test's first three comparisons only hold for
accounts on the **base** allowance. The 5× figure has no historical equivalent,
so accounts on `standard-account` cannot be reconciled against the old rollups
at all and should be excluded from those comparisons rather than explained away
afterwards.
