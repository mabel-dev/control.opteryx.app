# billing.opteryx — rate cards and charge computation

Status: **design only, not implemented.** Captures the shape agreed in
discussion before any dataset or route is created. Companion to
[api-v2.md](api-v2.md), which owns the account/member/workspace model this
builds on; that doc's Plans section is load-bearing here and is referenced
rather than repeated.

**There are no billed customers yet, and that is why this is being reviewed
now.** It is load-bearing for several decisions below, so it is stated once
here rather than implied: nothing has ever been invoiced, so no historical
figure this pipeline produces is a record of money anyone owed or paid. Every
price, allowance and meter in this document is still free to change. The window
closes at the first signup — after that, adding a meter is a price rise,
changing a price needs notice, and a rounding bug becomes a refund. Anything
that should be different is cheapest to make different **before** that, and the
cost of deferring is not evenly spread: prices are easy to revise later, an
absent meter is not.

## The problem

Prices are literals inside materialized view SQL. All four of them, in
[billing_materialized_views.sql](../../../xb500.opteryx/scripts/billing_materialized_views.sql):

| Rollup | Price | Allowance |
|---|---|---|
| `opteryx.ops.query_count_billing` | £0.10 per 1000 queries | 100 queries per day |
| `opteryx.ops.storage_billing` | £0.00003 per GB-hour | 5 GB at every hour |
| `opteryx.ops.processed_billing` | £0.001 per GB | 5 GB per calendar month, apportioned across its days |

(Three rollups, not four. `opteryx.ops.ai_usage_billing` appears in
`billing_materialized_views.sql` but **does not exist in production** — verified
2026-08-14 against the live catalog. Either that section was never run or the
view was dropped. It is therefore not a retirement candidate; there is nothing
to retire. The door services still key a row-level filter on it, which is
harmless — a filter on a relation that does not exist matches nothing — but the
key is a phantom and should be dropped when the tuples are replaced by the
`platform.billing.*` pattern.)

Three consequences, in descending order of how much they hurt:

1. **A price change restates history.** The view is recomputed from the base
   table on every refresh, so editing the literal re-prices every past day at
   the new rate. There is no way to charge last month at last month's price.
   That alone blocks putting anyone on `payg`.
2. **There is no per-account variation.** `free`/`prepaid`/`payg` differ only
   in whether limits are enforced and who is charged; there is no mechanism
   for a negotiated rate, a discount, or committed-use pricing.
3. **Allowances are welded to prices** in the same expression, so the free
   tier is a constant every account gets rather than an attribute of what
   they bought.

A rate card fixes (2) directly. Effective dating fixes (1). Separating
quantities from money fixes (3) and stops the two classes of correction —
"we metered it wrong" and "we priced it wrong" — from being the same edit.

## Where this lives

**New relations are created in `platform.*` from the start**, not in
`opteryx.ops` and migrated later. Two reasons beyond avoiding rework:

- `opteryx.ops` is the house workspace's operational namespace and holds **17
  datasets** (verified against the live catalog, 2026-08-14): `audit_log`,
  `billing`, `catalog_changes`, `compaction_log`, `expiration_log`,
  `gcs_inventory`, `improvmx`, `policy_changes`, `processed_billing`,
  `query_count_billing`, `request_log`, `sast_findings`, `stderr_log`,
  `stdout_log`, `storage_billing`, `user_accounts`, `varlog`. Thirteen of them
  carry no `billing_account` column, so the namespace can never be covered by a
  single row-level visibility rule — a blanket `opteryx.ops.*` filter would
  make all thirteen unqueryable for non-admins.
- The workspace name `platform` is now reserved
  ([workspaces.py](../../app/routes/v1/workspaces.py) —
  `RESERVED_WORKSPACE_NAMES`), and `opteryx-core` now supports pattern-keyed
  visibility filters
  ([logical_planner.py](../../../opteryx-core/opteryx/planner/logical_planner/logical_planner.py)
  — `apply_visibility_filters`), so the namespace can be secured with one key
  instead of an enumerated allowlist in every door service.

**Two namespaces, and the split is a security boundary, not tidiness:**

- `platform.billing.*` — account-scoped. **Every relation here carries a
  `billing_account` column.** That is the admission rule that makes a single
  `{"platform.billing.*": [("billing_account", "Eq", …)]}` filter correct for
  the whole namespace, including relations that do not exist yet.
- `platform.pricing.*` — reference data, not account-scoped. The rate card
  itself has no `billing_account` column and therefore *cannot* live in the
  namespace above: under the pattern filter it would fail to bind and be
  unqueryable. That is the fail-closed behaviour working as intended, and it
  is the signal that the relation belongs elsewhere.

This is also the right access answer. A tenant has no business reading the
rate card table, where they would see other accounts' negotiated prices. They
see the price that was applied *to them*, as a column on their own
`charges_daily` rows.

## Data model

### `platform.pricing.rate_card`

```
rate_card_id      VARCHAR    -- "standard-individual", "standard-account",
                             -- "acme-2026", …
meter             VARCHAR    -- see Meters below
effective_from    TIMESTAMP
effective_to      TIMESTAMP  -- NULL = still in force
unit              VARCHAR    -- what `unit_price` is per: "query",
                             -- "gigabyte_hour", "gigabyte"
included_units    DOUBLE     -- the DAILY allowance — see Allowances
included_unit     VARCHAR    -- what `included_units` is in. USUALLY equal to
                             -- `unit`, but not for storage — see below
allowance_basis   VARCHAR    -- "daily_total" | "per_sample". HOW the allowance
                             -- is applied, not just how much. Storage is the
                             -- one `per_sample` meter; getting this wrong
                             -- invoices accounts inside the free tier
on_exceed         VARCHAR    -- "bill" | "block". A zero price means "free
                             -- forever", not "refuse further usage" — an
                             -- unbilled account is capped, not given free
                             -- usage, and the card has to say which
unit_price        DECIMAL(18, 8)  -- scale 8: finest live price is £0.00003;
                             -- precision 18 keeps the physical type int64-backed
                             -- (>18 switches to DECIMAL128)
currency          VARCHAR
```

**`cost` is nonetheless computed in floating point.** `units` and
`included_units` are DOUBLE, and `DOUBLE * DECIMAL` promotes to FLOAT64, so
declaring `unit_price` as DECIMAL does not by itself give exact decimal money
arithmetic — it matches what the `opteryx.ops.*_billing` views already do.
Deliberate for now: changing the arithmetic at the same time as the allowance
shape would confound the reconciliation, where storage must match the old view
*exactly* and a penny-level drift would read as a threshold bug. Moving `units`
and `included_units` to DECIMAL is the follow-up, after reconciliation passes
and before the first invoice.

Keyed by card, **not by account**. Each standard card is three rows — one per
meter — however many accounts are on it. A price change closes the affected
rows (`effective_to`) and inserts their replacements; a negotiated deal inserts
three more under a new `rate_card_id`.

### `platform.billing.account_daily`

```
billing_account   VARCHAR
snapshot_date     TIMESTAMP  -- the day this state was in force
is_billed         BOOLEAN    -- effective_plan(...) != 'free'
rate_card_id      VARCHAR    -- negotiated card, NULL for everyone on standard
```

One row per billing account per day: a **daily snapshot**, not an
effective-dated range. Both facts the pricing join needs about an account live
here, because both change over time and history has to be priced with the state
that was actually in force.

Snapshotting rather than SCD2 is deliberate. The source is Firestore, which
holds only current state — deriving effective ranges would mean diffing
consecutive exports and maintaining the ranges, and getting that wrong
misprices history silently. A snapshot joined on `snapshot_date = billing_date`
*is* "the state in force that day", with no ranges to maintain. It also matches
how the fleet already exports Firestore (`extract_firestore_auth_clients`
appends a full pass each run). A missing snapshot drops that day from the inner
join — the same failure mode as a card gap, covered by the same assertion.

**This does not reintroduce a rate card per account.** The card table stays two
standard cards of three rows each; `rate_card_id` here is NULL for everyone on
standard terms and non-NULL only for genuine negotiated deals. What this
relation carries is account *state*, which is small, not pricing, which is
shared. Ten thousand accounts cost ten thousand narrow rows a day and still
only six rows of pricing.

Carries `billing_account`, so it sits correctly under the
`platform.billing.*` filter: an account can see its own state and no one
else's.

Carries `billing_account`, so it sits correctly under the
`platform.billing.*` filter: an account can see which card it is on, and only
its own row.

### `platform.billing.usage_hourly`

```
billing_account   VARCHAR
billing_hour      TIMESTAMP
meter             VARCHAR
units             DOUBLE     -- raw metered quantity for that hour
```

Storage only, and it exists for one reason: its allowance is applied per
hourly sample, so the threshold has to be evaluated before the day is summed.
Aggregating first destroys the information — see
[The generic billable-units formula](#the-generic-billable-units-formula-does-not-work-here).

Deliberately *not* the place the allowance is applied. Usage relations carry
quantities with no allowance baked in; `charges_daily` reads this at hourly
grain, applies the threshold per row, and sums. The alternative — storing
already-thresholded billable GB-hours in the usage layer — is fewer relations
but couples usage to the rate card, which is the coupling this whole design
exists to remove.

### `platform.billing.usage_daily`

```
billing_account   VARCHAR
billing_date      TIMESTAMP
meter             VARCHAR
units             DOUBLE     -- raw metered quantity, no allowance applied
```

Quantities only, no money and no allowance. A straight port of the existing
rollups' inner aggregation with the pricing arithmetic removed. `meter` moves
from being separate relations to a column, so a new meter is rows rather than
a new dataset — and is covered by the same rate card join without touching
anything.

Queries and queried data are priced from here. Storage appears here too, as the
day's GB-hour total, for reporting — but `charges_daily` prices it from
`usage_hourly`, never from this, because the threshold needs hourly grain.

### `platform.billing.charges_daily`

```
billing_account   VARCHAR
billing_date      TIMESTAMP
meter             VARCHAR
units             DOUBLE     -- carried through from usage_daily
included_units    DOUBLE     -- what the card allowed, for the period
billable_units    DOUBLE
unit_price        DECIMAL    -- the rate actually applied
currency          VARCHAR
rate_card_id      VARCHAR    -- which card decided it
cost              DECIMAL
```

Deliberately carries the inputs to its own arithmetic, not just the answer.
An invoice line a customer disputes has to be explainable without re-running
a join against tables that have since moved on.

### Firestore: `billing_accounts/{account_id}.rate_card_id`

```
rate_card_id: string | null    # null = standard
```

Source of truth for the mapping. Nullable, and null is the overwhelmingly
common case — same posture as `billing_account: null` in api-v2.md, where the
default state is an absent field rather than a written-out default.

## How an account reaches its card

This is the part a first pass of this design left implicit, and it does not
work implicitly: the rollup is SQL over datasets and **cannot join to
Firestore**. `rate_card_id` sitting on the account document is invisible to
it.

So the mapping is exported into the datalake on the same hourly cadence as
everything else, by a new xb500 operation modelled directly on
[extract_firestore_auth_clients.py](../../../xb500.opteryx/app/operations/extract_firestore_auth_clients.py),
which already does exactly this shape of job (Firestore collection → morsel →
Opteryx table) for `auth_clients` → `opteryx.ops.user_accounts`.

The resolution is two effective-dated joins, with the default supplied by
`COALESCE` rather than by a row:

```sql
FROM platform.billing.usage_daily AS u
JOIN platform.billing.account_daily AS a
       ON a.billing_account = u.billing_account
      AND a.snapshot_date  = u.billing_date
JOIN platform.pricing.rate_card AS r
       ON r.rate_card_id = COALESCE(
              a.rate_card_id,
              CASE WHEN a.is_billed THEN 'standard-account'
                   ELSE 'standard-individual' END)
      AND r.meter = u.meter
      AND u.billing_date >= r.effective_from
      AND (r.effective_to IS NULL OR u.billing_date < r.effective_to)
```

`COALESCE` on `rate_card_id` is what keeps negotiated deals to one row each
instead of a row per customer: NULL means "whichever standard card this
account's state selects".

**Neither join is a left join, deliberately.** Usage for an account with no
snapshot that day, or against a meter with no rate in force, is a gap someone
has to explain — it must surface as a missing row, never silently become £0.
Both are covered by the assertion in Open items.

### `is_billed` must be derived, not a new flag

The default is conditional because a configured billing account gets **five
times** the base allowance ([Allowances](#allowances)), so there are two
standard cards rather than one. Resolving which needs a paying/not-paying
signal visible to SQL.

**That signal already exists and must not be reinvented.**
`effective_plan(account_id, account)` in
[app/billing_accounts.py](../../app/billing_accounts.py) is the authority on
whether an account is on a paying footing: it resolves the payment-method rule
(no card attached → `free`, whatever `plan` says, for `prepaid` as well as
`payg`) and the house exemption, and api-v2.md is explicit that reading
`account.plan` directly is wrong. A separate `billing_configured` boolean with
its own semantics would be a second answer to the same question, free to drift
from the first — and the drift would show up as allowance sizes, i.e. as money.

So the exported column is **`is_billed`, defined as
`effective_plan(...) != 'free'`**, computed by the exporter using that
function, not re-derived from raw fields. Same lesson the design already
learned for `rate_card_id`: the rollup cannot call Firestore *or* Python, so
whatever decides this has to be resolved at export time and shipped as data.

**The house account is the edge case.** `effective_plan` returns `house` for
account `opteryx`, which is `!= 'free'` and so resolves to
`standard-account` — it would accrue charges that are never invoiced. Harmless
today, and arguably useful (house usage costed at standard rates is a real
number to have), but it should be a deliberate choice: either a `house` card
priced at zero with `on_exceed = 'bill'`, or an explicit exclusion in
`charges_daily`. Not left to fall out of a `!=`.

**Both standard cards need gap-free effective ranges**, or the inner join
silently drops days. Worth a scheduled assertion rather than trust — and there
are now two cards to assert over, not one.

## Meters

`meter` becomes the join key between usage and price, which makes its
vocabulary a schema, not a convention. It is currently defined in **two
places**:

- [opteryx-core `BillingEventType`](../../../opteryx-core/opteryx/managers/billing/__init__.py)
  — `QUERY_EXECUTION`, `DATA_PROCESSED_BYTES`, `DATA_STORAGE_BYTES`
- [agent.opteryx `BillingEventType`](../../../agent.opteryx/app/managers/billing/__init__.py)
  — `CONVERSATION_TURN`, `INPUT_TOKENS`, `OUTPUT_TOKENS`, `SQL_DESCRIBED`,
  `DATASET_DESCRIBED`

Two parallel enums, no shared definition, and `ops.billing` accepts whatever
either of them writes. Before meters are a billed dimension, one of them needs
to own the vocabulary — or, at minimum, `platform.pricing.rate_card` needs a
row for every value either enum can emit, and something that fails loudly when
an unpriced `billing_event` shows up in the base table.

**Three meters, not four:**

| Meter | Sourced from `billing_event` | Unit | Basis |
|---|---|---|---|
| `query_execution` | `QUERY_EXECUTION` | query | daily_total |
| `data_storage` | `DATA_STORAGE_BYTES` | gigabyte_hour | **per_sample** |
| `data_processed` | `DATA_PROCESSED_BYTES` | gigabyte | daily_total |

### AI is out of scope

**Decided: all AI features are bring-your-own-key, and AI is not a billing
concern.** No AI meter, no AI allowance, no AI charge. An earlier pass of this
doc proposed an `ai_tokens` meter and zero-priced rows for `CONVERSATION_TURN` /
`SQL_DESCRIBED` / `DATASET_DESCRIBED`; **none of that is built, and none of it
should be.**

Everything else about AI — the shared default provider, how `agent.opteryx`
attributes its events, and the retirement of `opteryx.ops.ai_usage_billing` —
is owned outside this design and tracked outside this document. Nothing here
depends on how it lands.

## Allowances

**Every allowance is daily, and unused allowance does not carry forward.**
Confirmed as the commercial intent and now stated on the public
[cost model page](https://docs.opteryx.app/docs/core-concepts/cost-model), which
is the customer-facing commitment — the implementation follows it, not the
other way round.

An allowance belongs to a **billing account**, not to a user or a workspace,
and a user with no account is their own account for this purpose. A configured
account receives **five times** the base allowance — a flat multiple that does
not scale with the number of users, so consolidating people under one account
is not penalised:

| Meter | Unbilled user (base) | Billing account | Basis |
|---|---|---|---|
| `query_execution` | 100 per day | 500 per day | daily total |
| `data_storage` | 5 GB threshold | 25 GB threshold | **per hourly sample** |
| `data_processed` | 1 GB per day | 5 GB per day | daily total |

Allowances above are a change of *shape*. `data_processed` is also a change of
*price* — see [Prices](#prices-and-what-each-meter-is-for). Query and storage
prices are unchanged from what is live today.

**Unbilled accounts are capped, not given free usage.** Usage above the base
allowance is *blocked*, which a zero price cannot express — hence `on_exceed`
on the card. The enforcement point is **not** this pipeline: blocking needs a
live count in the request path, and `usage_daily` is an hourly-refreshed
materialized view that would be up to an hour stale — long enough to overshoot
badly. Wherever the cap is enforced today, it stays there. The card records the
intent so the two can be reconciled; it does not become the mechanism.

The daily rule is **a change from what one of the three meters does today**,
and the change is not neutral:

| Meter | Today | Under the daily rule |
|---|---|---|
| queries | 100 per day | unchanged |
| storage | 5 GB free at every hourly sample | unchanged — the per-sample threshold is preserved |
| processed | 5 GB per calendar month, apportioned across the month's days pro rata to each day's usage | a daily allowance, no monthly pooling |

The processed meter is the one that moves. Today a customer can have a heavy
day and a light one and pay nothing if the month's total is under 5 GB;
under the daily rule the heavy day is billable on its own. That is exactly what
"not carried forward" means, and it is strictly less generous than the pooled
behaviour. It also removes the awkwardness in the current view — the
apportionment depends on the month's total, so a day's charge cannot be
computed from that day's row, which is why `processed_billing` needs a
self-join today and `charges_daily` will not.

**Consequence for the acceptance test:** `charges_daily` will *not* reproduce
`processed_billing`'s historical figures, and should not be expected to. The
test has to be split — `query_count_billing` and `storage_billing` reproduce
exactly; `processed_billing` is compared to quantify the change rather than to
match. See Migration.

### Storage is a stock, not a flow — and that is why it needs `included_unit`

Queries and queried data are **flows**: a quantity consumed over a period, so a
daily allowance is a quota in the same unit the meter counts. 100 queries a
day; 1 GB of scanned data a day. `included_units` and `unit` agree.

Storage is a **stock**: an amount held, not consumed. The meter counts
GB-hours, but the allowance customers are sold is 5 GB *held at any time*.
Those are not the same statement, and converting one into the other changes
what is free:

- **Threshold (what the system does today):** at each hourly sample, the first
  5 GB is free and the excess is billable. `storage_billing` computes exactly
  this — `CASE WHEN gb_at_hour > 5 THEN gb_at_hour - 5 ELSE 0 END`, summed
  across the day.
- **Pool (what "120 GB-hours per day" would mean):** the customer gets 120
  GB-hours to spend however they like. Storing 120 GB for one hour and nothing
  for the other twenty-three costs **nothing** under a pool, and 115 GB-hours
  under a threshold.

`5 GB × 24 h = 120 GB-hours` is arithmetically true and semantically wrong as
an entitlement. Publishing the pool form would silently make spiky storage free
and is strictly more generous than both the current behaviour and the intent.

So the storage allowance stays a threshold: `included_units = 5`,
`included_unit = 'gigabyte'`, `allowance_basis = 'per_sample'`, while `unit`
remains `gigabyte_hour` for pricing. The 120 GB-hours/day figure is publishable
as a **cap** ("up to 120 GB-hours per day") but never as a budget.

#### The generic billable-units formula does not work here

An earlier pass of this doc gave one expression for every meter:

```sql
GREATEST(u.units - r.included_units, 0) AS billable_units
```

For storage that is not slightly off, it is a different calculation, and it
**invoices accounts that are inside the free tier**. `units` is GB-hours
accumulated across the day; `included_units` is a GB threshold applied to each
hourly sample. Subtracting one from the other is dimensionally meaningless:

| Account holding a constant 4 GB, all day | Result |
|---|---|
| Correct (per-sample threshold) | every sample is under 5 GB → 0 billable GB-hours → **£0** |
| Generic formula | 4 × 24 = 96 GB-hours; 96 − 5 = **91 billable GB-hours, charged** |

The existing `storage_billing` view already gets this right and must not be
regressed:

```sql
SUM(CASE WHEN gb_at_hour > 5 THEN gb_at_hour - 5 ELSE 0 END)
```

**The threshold has to be applied while hourly grain still exists.** Once
`usage_daily` has aggregated to a day, per-sample excess cannot be recovered
from the daily total — the information is gone. That is a data-model
constraint, not a SQL detail, and it is why
[`platform.billing.usage_hourly`](#platformbillingusage_hourly) exists.

So `charges_daily` branches on `allowance_basis` rather than applying one
expression to everything. `included_unit` records the dimensional mismatch;
`allowance_basis` is what acts on it.

## Prices, and what each meter is for

The mechanism above is neutral about what the numbers are. They are not
arbitrary, and they are not all set the same way — two of the three are not
"recover the cost of serving this meter" at all. Recorded here because a price
whose rationale is unwritten gets optimised away by whoever inherits it.

| Meter | Price | What it is for |
|---|---|---|
| `query_execution` | £0.0001 per query (£0.10 per 1000) | A workload-shape lever. Not cost recovery. |
| `data_storage` | £0.00003 per GB-hour | Margin on held data. Effectively uncapped, because storage is billed on logical bytes and held compressed. |
| `data_processed` | £0.004 per GB (£4 per TB) | The cost-recovering meter. |

### `data_processed` at £4/TB is set from measured cost

**Raised from £0.001/GB with this work.** The old figure was below cost. One
month of production traffic on the previous engine — 2,135 queries, 1.24 TB
processed — cost £3.80 to serve, or **£3.06 per TB**, against £1.00 per TB of
revenue. The current engine is roughly 3x faster, which brings marginal cost to
**£1.02 per TB** and makes £0.001/GB break-even to within 2% — not thin margin,
no margin.

That is genuine marginal cost, not a fully-loaded figure with idle netted in:
execution is on Cloud Run and scales to zero.

£4/TB holds a **74.5% contribution margin on this meter, at every scale**,
because revenue and cost both scale linearly with bytes processed. It is also
the point of diminishing returns — £3→£4/TB buys 8.5 margin points, £4→£5 buys
5 — which is why the number is £4 and not higher.

Two consequences worth writing down rather than rediscovering:

- **Query execution is not the only thing this meter funds.** The £1.02/TB is
  execution alone. Control plane services, catalog and Firestore reads, the
  request/audit/stdout/stderr/var log datasets and the rollup refreshes are all
  real recurring cost and none of them are in that number.
- **At £4/TB, Opteryx is no longer the cheap option on scanned data.** Athena
  lists at $5.00/TB and BigQuery on-demand at $6.25/TB, so £4.00/TB is at or
  slightly above Athena and roughly 19% under BigQuery. A price story, if one is
  wanted, now has to come from storage, from the query fee, or from the absence
  of minimums — not from this meter.

### `query_execution` at £0.10 per 1000 is a lever, not a cost

**This price is deliberately not cost-based and must not be "corrected" to
match the cost of serving a query.** Its job is to make one workload shape
unattractive: very small datasets queried at very high throughput, and complex
queries over very little data.

Both are precisely the cases where `data_processed` under-recovers. The bytes
are small, so the meter that tracks cost barely registers, while the work does
not shrink with them. A per-query fee is the only one of the three meters that
prices *requests* rather than *bytes*, so it is the only place that shape can be
made to cost anything.

The resulting split is intended: a workload of many tiny queries pays mostly per
query, a workload of few large scans pays mostly per GB. Anyone proposing to cut
or remove this price is proposing to make high-frequency small-query workloads
approximately free, and should say so in those terms.

It does not close the gap fully, and should not be mistaken for having done so.
In the sample month above, execution time had a **7.45s mean against a 1.17s
median** — even crediting every query with the median, ~84% of total compute sat
in the tail above it. A flat per-query fee charges the 1-second query and the
60-second query identically. The lever shapes the incentive; it does not price
the tail. Whether that needs a fourth meter (execution seconds) or a ceiling in
the request path is [open](#open-items).

## Rounding

Not a detail that can be left out: today the three priced views round
**differently**, and the rounding is part of the price.

- queries: `CEILING((billable/1000) * 0.1, 1)` — one decimal place
- storage: `CEILING(CEILING(billable_gb_hours) * 0.00003, 2)` — billable units
  rounded up to whole units *first*, then cost to two places
- processed: `CEILING(CEILING(billable_gb) * 0.001, 2)` — same shape as storage

**This is already decided, and not by us.** The published
[cost model](https://docs.opteryx.app/docs/core-concepts/cost-model) states the
terms plainly: *"Usage is rounded up to the next whole unit"* and *"Charges are
rounded up to the nearest penny (£0.01)"*. Those are the customer-facing
commitment, so they are the rule `charges_daily` implements — round billable
units up to whole units, then cost up to 2dp.

Storage and processed already do exactly that. **The query meter does not**:
`CEILING(…, 1)` rounds to the nearest 10p, so an account owing £0.04 in query
charges computes to £0.10. That contradicts the published terms and is worth
fixing whether or not rate cards ever ship.

It is **not** an overcharge, and an earlier pass of this doc was wrong to call
it one. Nothing has been invoiced, so the discrepancy has never reached anyone —
there is no gap to quantify, no remediation owed, and no reason to treat the fix
as anything other than a bug fix. Fix it before the first invoice and it never
becomes one.

## Invoices

`GET /v1/invoices` and `/v1/invoices/{id}` are placeholders returning `[]` and
a `not_found` stub today
([invoices.py](../../app/routes/v1/invoices.py)), so there is
nothing to unpick — but they cannot become a view over `charges_daily`.

An invoice is **frozen on issue**: its lines are written down, stamped with
the `rate_card_id` and the `units`/`unit_price` they were computed from, and
never recomputed. A materialized view over a mutable rate table is not an
invoice; it is a live query that happens to have looked right when someone
last read it.

`charges_daily` is what an invoice is *generated from* and what a customer
watches mid-month. Once issued, the invoice is the record.

## Visibility and access

- `platform.billing.*` — one pattern-keyed row filter per door service,
  replacing the hand-maintained `BILLING_RELATIONS` tuples in
  [odata](../../../odata.opteryx/app/auth/permissions.py),
  [flight](../../../flight.opteryx/app/auth/permissions.py) and
  [worker](../../../worker.opteryx/app/visibility.py). Blanket authenticated-read
  grant covers the namespace, not a list of names.
- `platform.pricing.*` — no blanket grant. Admin-only, or a public grant on
  the standard cards alone if the pricing page ever wants to read it from the
  engine.
- The `data_admin` exemption is unchanged: it returns no filters at all and
  sees every account's rows.

The property this relies on, verified in
[test_row_visibility_filters.py](../../../opteryx-core/tests/unit/security/test_row_visibility_filters.py):
a relation under a pattern-covered namespace that *cannot* carry the scoping
column raises `ColumnNotFoundError` rather than serving rows. A new
`platform.billing.*` dataset that forgets `billing_account` breaks loudly on
first query instead of leaking every tenant quietly.

## Decisions taken

All settled. Recorded here rather than buried in the model, because each is
cheap to revisit now and expensive later.

- **`data_processed` is £0.004 per GB (£4/TB)**, raised from £0.001 on measured
  cost — the old price was break-even against a marginal £1.02/TB. Query and
  storage prices are unchanged. See
  [Prices](#prices-and-what-each-meter-is-for).
- **The query fee is a workload-shape lever, not cost recovery**, and is priced
  to discourage tiny datasets queried at high throughput. See
  [`query_execution` is a lever](#query_execution-at-010-per-1000-is-a-lever-not-a-cost).
- **Allowances are daily and do not carry forward** — confirmed, and now
  published. See [Allowances](#allowances).
- **A configured billing account gets 5× the base allowance**, as a flat
  multiple that does not scale with user count. Resolved through two standard
  cards rather than a row per customer — see
  [`is_billed` must be derived](#is_billed-must-be-derived-not-a-new-flag).
- **AI is bring-your-own-key and out of scope** — no meter, no allowance, no
  charge. See [AI is out of scope](#ai-is-out-of-scope).
- **Unbilled accounts are blocked, not billed** above their allowance, recorded
  on the card as `on_exceed` but enforced in the request path, not here.
- **Rounding follows the published terms** — whole units up, then to the
  penny. See [Rounding](#rounding).
- **No price proration.** A price change mid-month does not prorate; each day
  is priced at the rate in force on that day, which falls out of the effective
  dating with no extra machinery. A customer whose price changes on the 15th
  gets 14 days at the old rate and the rest at the new one.
- **Currency is a column, GBP is the only value.** Everything today is
  `_gbp`-suffixed and single-currency. The column costs nothing now and is a
  migration of every historical row later.

- **The daily queried-data allowance is 1 GB** (5 GB on a billing account),
  raised on 2026-11-10 from 0.167 GB: at 0.167 GB a free user could not run
  one ordinary query against the sample datasets. Published as
  `1 GB a day (about 30 GB a month)`. The reasoning below was written for the
  original figure and still holds for the shape of the rule — a fixed daily
  number, the monthly one an approximation of it.
- *(Original, superseded figure.)* **The daily queried-data allowance is 0.167 GB**, from a fixed 30-day month
  (`5 GB ÷ 30`), rounded up. Not `÷ actual days in month`: that preserves the
  5 GB monthly total exactly but makes the daily figure different in February,
  April and May, which is harder to publish, explain and assert. The fixed
  divisor delivers 5.167 GB in a 31-day month and 4.667 GB in February — so
  **the monthly figure stops being the headline** and becomes an
  approximation, exactly as a 720-hour month is an approximation when quoting
  an hourly price. Nothing in the arithmetic is denominated in months, so
  28/29/31 never has to reconcile. Published as
  `0.167 GB/day (approximately 5 GB per month)`.
- **The storage allowance is a threshold, not a pool** — see
  [Storage is a stock](#storage-is-a-stock-not-a-flow--and-that-is-why-it-needs-included_unit).

## Migration

Two seed cards, three meters each. Prices are identical across both — only the
allowance differs.

`standard-individual` (no billing configured, `on_exceed = 'block'`):

| meter | included_units | included_unit | allowance_basis | unit_price | unit |
|---|---|---|---|---|---|
| `query_execution` | 100 | query | daily_total | £0.0001 | query |
| `data_storage` | 5 | gigabyte | **per_sample** | £0.00003 | gigabyte_hour |
| `data_processed` | 1 | gigabyte | daily_total | £0.004 | gigabyte |

`standard-account` (billing configured, `on_exceed = 'bill'`):

| meter | included_units | included_unit | allowance_basis | unit_price | unit |
|---|---|---|---|---|---|
| `query_execution` | 500 | query | daily_total | £0.0001 | query |
| `data_storage` | 25 | gigabyte | **per_sample** | £0.00003 | gigabyte_hour |
| `data_processed` | 5 | gigabyte | daily_total | £0.004 | gigabyte |

(£0.10 per 1000 queries expressed per query — a lever, not cost recovery, see
[Prices](#query_execution-at-010-per-1000-is-a-lever-not-a-cost). Whether the
card should carry a `per_units` divisor instead of a fractional unit price is an
open item — fractional pennies invite rounding drift.)

**One row per meter, £0.004 back-dated over all history — not two rows split at
go-live.** The rise from £0.001 would normally need its predecessor retained so
history is priced at the rate that was in force, and that is exactly what the
effective dating is for. It is not needed here, because
[nothing has ever been invoiced](#billingopteryx--rate-cards-and-charge-computation):
there is no historical charge to preserve, and a retained £0.001 row would make
`charges_daily` report revenue at a price nobody was ever asked to pay.

Back-dating instead gives the more useful property. `charges_daily` over full
history then answers **"what would this usage have earned at today's prices"**,
which is the question a pre-revenue business actually has, and it makes the
whole corpus of historical usage a free test set for the pricing.

**This is a one-time launch convenience and expires at the first invoice.**
From then on a price change closes the old row and opens a new one, and
`charges_daily` becomes a record rather than a valuation. So this design's
effective dating is not exercised by the £4/TB change and stays unproven until
the *second* price change — worth knowing, because "we have never actually run
two rates" is a different risk posture from "we do this routinely".

`effective_from` on every seed row is therefore early enough to cover the
oldest day in `opteryx.ops.billing`, **not** the date the table is created —
otherwise the first join drops every historical day.

**Acceptance test — compare units, not money.** Reproducing the old rollups'
*charges* was only ever a requirement because customers had been billed off
them. [None have](#billingopteryx--rate-cards-and-charge-computation), so
matching cost proves nothing and, on two of the three meters, is now expected to
fail for reasons that are deliberate. What still has to be right is the
**metering port** — and that is a claim about quantities.

So the assertion moves down a column. Run `charges_daily` against full history,
per account per day, and check each of the three values separately, because
each has a different expectation:

| Column | Expected to match the old rollups? |
|---|---|
| `units` (raw metered quantity) | **Yes, on all three meters, exactly.** This is the port check. |
| `billable_units` (post-allowance) | Queries and storage yes; processed no — the allowance changed. |
| `cost` | Storage only. Queries changed rounding, processed changed price *and* allowance. |

1. **`units` on all three meters — must match exactly.** A straight port of the
   existing inner aggregation with the pricing arithmetic removed should be
   arithmetically identical. This is the one unconditional assertion in the set,
   and it is the one that catches a broken port.
2. **`storage_billing` end to end — must match exactly, including `cost`.**
   Price, allowance and rounding are all unchanged, so this is the only meter
   where the whole chain is reproducible. **If it does not match, the per-sample
   threshold has been lost to daily aggregation** — see
   [the generic formula trap](#the-generic-billable-units-formula-does-not-work-here).
3. **`query_count_billing` cost — expected *lower* on every non-zero day**, by
   the 10p-vs-1p rounding difference. Confirm the gap is entirely explained by
   rounding and nothing else; it is not money owed to anyone
   ([Rounding](#rounding)).
4. **`processed_billing` cost — expected 4x higher, less the allowance change.**
   Both moved at once, so do not try to read a single difference. Report the
   per-account delta as a *sizing* number — what the current pricing would have
   earned on real historical traffic — which is the most useful output of this
   whole exercise given there is no revenue to compare against.
5. **A constructed case for the storage trap:** an account holding a constant
   4 GB all day must produce a **£0** storage charge. One assertion, and it
   catches the most likely and most expensive regression in this whole design.

Comparisons 1–4 hold against the *base* allowance figures only. The 5× account
allowance has no historical equivalent — it did not exist — so no account on
`standard-account` reconciles against the old rollups at all, and those accounts
should be excluded rather than explained away afterwards.

## Changes required in other repos

### `xb500.opteryx`
- New operation exporting `billing_accounts` → `platform.billing.account_daily`,
  one snapshot row per account per day carrying `is_billed` (computed via
  `effective_plan`) and any negotiated `rate_card_id` (model on
  `extract_firestore_auth_clients.py`).
- Build `platform.billing.usage_daily` from `opteryx.ops.billing`, replacing
  the pricing arithmetic in the existing rollups.
- Build `platform.billing.usage_hourly` for storage — required, not optional;
  the per-sample threshold cannot be applied after daily aggregation.
- Build `platform.billing.charges_daily`, branching on `allowance_basis`.
- **Refresh identity**: every one of these must be owned by `federator` (or
  another house principal) via `ALTER MATERIALIZED VIEW … OWNER TO`. A refresh
  running as an account-scoped identity bakes one account's rows into a shared
  table. See NOTE 2 in the existing MV script — this is a known trap, not a
  hypothetical.
- Note the existing four rollups already land four refresh triggers on
  `opteryx.ops.billing`, so each hourly commit fires four full recomputes.
  Adding more without consolidating makes that worse.

### `billing.opteryx`
- `rate_card_id` on the account document; `PATCH /v1/accounts/{id}` accepts it
  (admin-only — a `billing_admin` must not be able to set their own rate).
- Invoices stop being placeholders.

### door services (`odata`, `flight`, `worker`)
- Replace `BILLING_RELATIONS` enumeration with the `platform.billing.*`
  pattern key. Delete the tuples.
- Keep the base-table key until `opteryx.ops.billing` is retired.

### `opteryx-core` / `agent.opteryx`
- No changes required for the model above. The meter vocabulary question
  (two parallel `BillingEventType` enums) is the one thing that may force one.

## The `billing_account` field does not hold billing accounts

**Found when `charges_daily` first ran against real data (2026-08-14): it priced
3 of 11 meter-rows and silently dropped the other 8.** The inner join behaved
exactly as designed — a row with no matching account produces no charge rather
than a wrong one — but what it surfaced is that the meter's `billing_account`
field mostly contains something else.

Of the eight distinct values in a day's usage, one (`opteryx`) is a real billing
account. The rest are **workspace names** (`benchmarks`, `public`, `ichnos`,
`mitre`, `personal`, `platform`) or **identities** (`federator`).

Both are deliberate at the metering layer, and neither is wrong there:

- `record_storage_billing` writes the workspace name, with a comment saying so:
  storage is held by a workspace, not every workspace maps to an account, and
  attributing it to the holder "keeps the events honest and lossless; what is
  actually chargeable is decided downstream".
- `odata`'s `billing_account_from_claims` falls back to `sub` for a caller with
  no `billing_account` claim, so an unscoped individual bills to themselves.

The downstream resolution those two rely on was never built, and this design
assumed it had been. **Two mappings are missing**, both derivable from Firestore
data billing.opteryx already owns:

- **workspace → billing account** — `workspaces/{name}.billing_account`
- **identity → billing account** — the `billing_accounts/*/members/{identity}`
  collection group, the same lookup `authenticate.opteryx` does at mint time

They belong in the same daily-snapshot export as `account_daily`, and
`usage_daily` resolves through them before `charges_daily` prices anything.
Until then `charges_daily` covers only usage already attributed to a real
account, which today is the house account and nothing else.

Worth stating plainly: this is not a bug in the meters and not something a
backfill fixes. Tomorrow's usage has the same shape as today's.

## Open items

### Must be decided before the first signup

These are cheap now and expensive later, in that specific order. See the
[note on the review window](#billingopteryx--rate-cards-and-charge-computation).

- **Whether the tail gets its own meter — the only genuinely one-way door
  here.** The query fee shapes the incentive against small-data/high-complexity
  workloads but prices every query alike, while ~84% of measured compute sits
  above the median query. A fourth `execution_seconds` meter costs *rows* in
  this model, not schema — but adding one to a live customer's invoice is a
  price rise, while launching with one is just the price. Prices can be revised
  later; a meter that was never there is much harder to introduce. Decide it
  now, even if the answer is a wall-clock ceiling in the request path instead.
- **The query meter's 10p rounding.** Contradicts published terms. Not an
  overcharge and nothing is owed ([Rounding](#rounding)) — but only while that
  stays true. Fix it before the first invoice and it never becomes a refund.
- **The published cost model page must move with the price.** It is the
  customer-facing commitment and the implementation follows it, not the other
  way round, so it changes at or before go-live. Free to change today; a
  published price someone signed up on is not.
- **`per_units` on the card** vs fractional unit prices. £0.0001 per query
  invites rounding drift, and the fix is a schema column — the most expensive
  kind of change to make later.

### Not gated on launch
- **The house account's card.** `effective_plan` returns `house`, which is
  `!= 'free'`, so it falls into `standard-account` and accrues charges nobody
  invoices. Decide deliberately: a zero-priced `house` card, or an explicit
  exclusion.
- **Gap/overlap assertion covering both standard cards** — an uncovered day
  silently drops rows from the inner join. Should be a scheduled check.
- **Who may read `platform.pricing.rate_card`** — admin-only, or public for
  the standard cards.
- Retirement plan for the `opteryx.ops.*_billing` rollups once `charges_daily`
  supersedes them. Three of them, not four — `ai_usage_billing` does not exist.
- **Who creates the `platform` workspace, and how.** It does not exist, and
  `RESERVED_WORKSPACE_NAMES` means `PUT /v1/workspaces/platform` now returns 409
  for everyone including us — the reservation cannot tell a customer from an
  operator. The house workspace `opteryx` is in the same position and was
  hand-made out of band; `platform` needs the same. Worth deciding whether the
  reservation should carry an operator escape hatch, or whether out-of-band
  creation for house workspaces is the intended permanent answer.

**Closed:** meter vocabulary ownership. With AI out of scope all three meters
come from `opteryx-core`'s `BillingEventType`; `agent.opteryx`'s parallel enum
no longer feeds anything this design prices, so there is one owner by
construction rather than by agreement.
