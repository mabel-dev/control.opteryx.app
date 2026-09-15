# Billing belongs on the namespace

Status: **code for steps 2-5 is written and DEPLOYED; step 1 was skipped.**
The dual-write, drop cleanup, reader cutover and existence-on-`$properties`
changes are live across opteryx-catalog, control.opteryx, register.opteryx and
xb500.opteryx - but the index every one of those readers depends on was never
created, and neither was the backfill run. Confirmed 2026-09-15: the
opteryx-infra plan still lists `google_firestore_field.billing_account_id` as
*to add*, and `GET /v1/accounts/{id}/workspaces` has been answering 500 in
production since the deploy.

The ordering in this document was not wrong; it was not followed. Step 1 says
"No code reads it; an index over an empty collection group is free and inert",
which is precisely why it was easy to skip and expensive to skip - it is the
one step with a lead time and no local symptom. **Do step 1 and step 2 before
reading this as a description of production.**

Step 6 - retiring `workspaces/{name}` - waits on a billing period of xb500
agreeing with the index. Decided: unbilled namespaces are legitimate and stay
visible, unlisted and unpriced.

Related: `docs/design/consolidation.md` (the service merge this finishes),
`docs/design/api-v2.md` (the data model this edits)

## Why

`docs/design/consolidation.md` named the problem in its opening section and did
not fix it:

> Workspace was the clearest symptom: its existence, `billing_account` and
> members lived in `workspaces/{name}` in `(default)` under billing, while its
> access grants lived in `{workspace}/$policies/access` in `catalogs` under
> policy. One concept, two services, two databases.

The services merged; the databases did not. A workspace still exists in two
stores, and the split is not along a domain boundary — it is a fossil of which
service used to own which Firestore instance.

The argument for closing it is that **who pays for a workspace is a property of
the workspace, decided by policy, and enforced like one.** It answers the same
shape of question as a grant: this principal, this scope, this authority. It is
read on the same paths, at the same moments, by the same callers. The only
reason it lives somewhere else is that a different team wrote it.

`scripts/reserve_workspace_names.py` already made this exact argument for name
reservations and acted on it:

> A workspace IS a top-level collection in the `catalogs` Firestore database,
> holding a `$properties` document — that is what makes the name exist and what
> makes it unavailable. [...] This script follows that existing convention
> rather than keeping a separate list of names somewhere else, so there is one
> place that decides whether a name is taken.

This proposal applies the same reasoning to the billing account.

### What the split costs today

The two records drift, in both directions, by construction:

- **Namespace without registry doc.** Anything created outside
  `PUT /v1/workspaces` — every workspace bound by hand with
  `opteryx-catalog/scripts/bind_postgres_workspace.py`, for one — has
  `$properties` and grants but no `workspaces/{name}`.
- **Registry doc without namespace.** `DROP WORKSPACE` is SQL against
  opteryx-core and writes nothing here. The only `_workspace_ref(...).delete()`
  in the service is a create-rollback compensation
  (`routes/v1/workspaces.py:227`), so every dropped workspace leaves its billing
  document behind forever.

The listing already pays for this: `list_account_workspaces` is documented as "a
genuine two-database read per workspace", and it skips rows whose `$properties`
comes back empty precisely because the registry outlives the workspace.

It also produces user-visible wrongness. `get_catalog_binding` calls
`_get_workspace_or_404` against the registry *before* it reads the binding it
was asked for, so "does this workspace bill to someone?" gates "where do its
tables live?" — two unrelated questions. A workspace that is bound, queryable
and correctly granted answers 404 on every catalog-backed surface: the
permissions rail, the Studio tree mark, the Metastore panel. The `postgres`
workspace is in exactly this state right now.

## The surprise: this is mostly a deletion

`$properties` already carries most of it. `OpteryxCatalog.__init__` describes
the document as recording "`timestamp-ms`, `author`, `billing-account-id`,
`owner`", and `provision_catalog_namespace` stamps `billing-account-id` at
creation. The create route's own docstring calls `$properties` — not the
registry — the claim record:

> (1) comes first because it is also the claim record. It is the one document
> that says *which billing account holds this name*.

Field by field:

| `workspaces/{name}` | Already on `$properties`? | Disposition |
|---|---|---|
| `billing_account` | **Yes** — `billing-account-id` | Delete the copy. `$properties` is already authoritative. |
| `created_at` | **Yes** — `timestamp-ms` | Delete the copy. |
| `RESERVED_MARKER` | **Yes** — `CATALOG_RESERVED_MARKER` | Delete the copy. The create route already double-checks both and comments that only the `$properties` one catches real reservations. |
| `members` | No — but superseded by `$policies/access` | See §"members" below. Not moved. |

So the truth is already in the catalogs database, and has been since
`provision_catalog_namespace` was written. What the registry uniquely provides
is not a *fact* — it is an **index**: the ability to ask "which workspaces bill
to account X?". That is the whole of what has to be designed.

## The one thing that does not survive the move

A workspace is a **root collection** in the catalogs database
(`self._catalog_ref = self.firestore_client.collection(workspace)`), with
`$properties` as a document inside it. There is no parent collection holding all
workspaces, so there is nowhere to run `where("billing-account-id", "==", X)`.

Two call sites need that query today, plus two consumers outside this service:

| Caller | Query | Consequence if slow or wrong |
|---|---|---|
| `routes/v1/workspaces.py:661` `list_account_workspaces` | workspaces for an account | The Studio's manage-workspaces rail; a request path |
| `routes/v1/accounts.py:224` account deactivation guard | "any workspace still attached?" (`limit(1)`) | Lets an account be deactivated with live workspaces |
| xb500.opteryx `export_billing_attribution.workspace_accounts` | the whole map, `{workspace: account}` | **Mispriced or unpriced storage** — also used by `record_storage_billing` at emit time |
| register.opteryx `ownership.sole_owner_workspaces` | `members array_contains {identity, owner}` | Account deletion gated on the wrong thing — see §"members" |

### Options considered

**A. Enumerate root collections per request.** `client.collections()`, then read
each `$properties`. Rejected for the request paths. The precedent for this in
`opteryx-catalog` is exclusively offline scripts (`find_catalog_orphans.py`,
`collect_byte_counts.py`, `migrate_schema_type_names.py`); it is O(every
workspace in the fleet) reads to render one account's rail, and it cannot be
filtered server-side at all. It stays the right tool for the backfill in §5.

**B. A collection-group index inside the namespace.** Chosen. See below.

**C. Mirror the index into the accounts database.** Rejected — it reinstates the
two-store drift this change exists to remove, just with different coordinates.

### The index (option B)

A document under the workspace whose *collection id* is fixed, so a collection
group query can reach every workspace at once:

```
{workspace}/$billing/billing-account/current
    account_id:  "acct_123"
    workspace:   "erp"            # so a hit needs no path walk
    since_ms:    1757808000000
```

```python
client.collection_group("billing-account").where("account_id", "==", account_id)
```

Plain field names rather than `$properties`' kebab-case, because these are
*queried*: a hyphen in a bare Firestore field path is a parse error unless
backtick-quoted at every use. `$policies/access` and `members`, the other
queried documents, already use plain names; kebab-case is for `$properties`,
which is only ever read whole.

Why this shape:

- **It mirrors `$policies/access` exactly** — `_catalog_ref.document("$policies")
  .collection("access")` is the same document-then-subcollection pattern, and
  grants are already queried across workspaces this way. `impact.py`,
  `trigger_firing.py` and the relationships/listeners paths all use
  `collection_group` over a fixed subcollection id; this is house idiom, not a
  new mechanism.
- **The id cannot collide with customer data.** In this database, user-supplied
  names only ever appear as *document* ids (a collection/schema name is a
  document in the workspace's root collection; a dataset is a document under
  `datasets`). Every collection id is a library constant — `datasets`,
  `snapshots`, `triggers`, `relationships`, `tags`, `tasks`, `listeners`,
  `access`. `billing-account` joins that closed set. The `$` sigil on the parent
  document keeps it out of the namespace customers can address, the same way
  `$properties` and `$policies` are kept out.
- **One document per workspace, fixed id `current`.** A rebill overwrites rather
  than appending, so there is no window in which a workspace bills to two
  accounts, and no orphan to reap.

`$properties['billing-account-id']` stays the truth; this is a derived index,
and it is derived in the same database, which is the point — the two writes go
in **one Firestore batch** and either both land or neither does. That is exactly
what the current design cannot do at any price.

It requires a collection-group-scoped index on `billing-account.account_id`,
created **before** any code reads it. Indexes are no longer created
imperatively and recorded in the docstring of whichever function needs them:
they are declared as Terraform in opteryx-infra `firestore-terraform/`, both
databases in one file, and that config is the answer to "what indexes exist".
This one is `google_firestore_field.billing_account_id` in its `main.tf`.

```
terraform -chdir=firestore-terraform init
terraform -chdir=firestore-terraform plan   # expect: 0 to change, 0 to destroy
terraform -chdir=firestore-terraform apply
```

**Not gcloud.** An earlier draft of this section gave a
`gcloud firestore indexes fields update ... --index=query-scope=collection-group`
command, which cannot work: that subcommand's `--index` accepts only
`order` and `array-config`, so it rejects `query-scope` outright and there is
no gcloud spelling for a collection-group-scoped single-field index. It also
named the wrong project — both databases are in `mabeldev`. Creating one by
hand is how the previous inventory drifted from production, and because
`index_config` declares a field's *entire* configuration, a partial
hand-written update silently strips the collection-scoped indexes Firestore
maintains automatically. That has already happened to `datasets.sources` and
`snapshots.read-source-keys`.

Building an index backfills the whole collection group, so an apply is not
instant. A query is not served until its index is `READY`:

```
gcloud firestore indexes fields list --project=mabeldev --database=catalogs
```

## members

`members` is the one field with no home on `$properties`, and it should not get
one. It is already dead weight that two services read as though it were live:

- This service has known it is stale since `_is_workspace_owner` was written:
  "That array is written ONCE, when the workspace is created, and no route
  updates it. So it drifts from reality the moment anybody is granted or revoked
  afterwards." That is why the catalog route reads `$policies/access` instead.
- register.opteryx does **not** know that. `sole_owner_workspaces` gates account
  deletion on `members array_contains {identity, "owner"}` — the membership as
  it stood at creation, not as it stands now. A revoked owner still blocks; a
  granted owner does not. It even carries a comment about failing open if the
  map shape ever changes, which is the second-order worry above a first-order
  bug.

The live grants are already collection-group queryable (`access`), so
`sole_owner_workspaces` becomes a query over grants — correct *and* cheaper than
its current alternative of "streaming every workspace in the fleet". That is a
prerequisite of this change, not a follow-up: dropping `members` without it
silently disables a guard on account deletion.

`PUT /v1/workspaces` keeps accepting `members` — it is the input genesis needs.
It simply stops storing a second, decaying copy of what genesis wrote.

## Consequences to design for, not discover

**`DROP WORKSPACE` must delete `$billing`.** `drop_workspace` already removes
`$policies/access` and `$properties` (`opteryx_catalog.py:2249-2251`,
`2295-2306`); the index doc must go with them. Today the failure mode is a
harmless orphan the listing skips. Afterwards the listing is driven *by* the
index, so a missed delete **resurrects a dead workspace** in the rail and in
billing attribution. This is the single most important line of the change.

**Idempotency on create changes key.** It compares `billing_account`/`members`
on the registry doc today. Afterwards it compares `billing-account-id` on
`$properties`. Consequence: a retry with the same account but *different*
members no longer 409s here — it re-attempts genesis, which 409s on its own once
grants exist. Accept and document; the ordering docstring's failure table is
edited accordingly.

**The three-write create becomes two.** (1) namespace-and-claim and (2) registry
collapse into one batched write in one database; genesis stays last and stays
the one-way door. The "(2) fails" row of the failure table disappears
completely, and with it the state it describes.

**`postgres` starts working, as a consequence rather than a fix.**
`_get_workspace_or_404` becomes a `$properties` existence check — which is the
thing that actually decides whether a workspace exists. Hand-made and unbilled
workspaces become visible to the catalog routes, which is correct: unbilled is a
legitimate state (platform, test, reserved), and xb500 already treats a
workspace with no account as *absent rather than defaulted* so it stays
unpriced. Nothing starts being charged to anyone as a result of this change.

**xb500 and register change database.** Both read `(default)` today; both must
read `catalogs`. Their service accounts need read access there before the
cutover — an ops prerequisite with a lead time, not a code change.

## Sequencing

Each step is independently deployable and reversible; nothing is deleted until
everything has stopped reading it.

1. **Index exists.** Create the collection-group index (command above). No code
   reads it; an index over an empty collection group is free and inert.
2. **Dual write.** Create writes `$billing/billing-account/current` in the same
   batch as `$properties`, and still writes the registry doc. Backfill script
   walks `client.collections()` (option A, offline, where it belongs), reads
   each `$properties['billing-account-id']`, writes the index. The same pass
   reports the two drift classes: namespaces with no registry doc (`postgres`
   and friends) and registry docs with no namespace (dropped workspaces).
   Reconcile by hand — this is the one step where the two stores' disagreement
   is a decision, not a bug to auto-resolve.

   The dry-run on 2026-09-15 surfaced three that must be settled BEFORE the
   write, because the backfill's "namespace wins" rule would otherwise act on
   them:

   - **`public`** — `$properties` says `public`, the old record says
     `opteryx`. Indexing it as written moves house reference data onto an
     account named after the workspace. If no such account exists this
     recreates the NULL-payer gap `scripts/backfill_house_workspace_billing.py`
     was written to close.
   - **`personal`** — `$properties` says `personal`, with no old record to
     disagree with. Same shape: a workspace name sitting in an account field.
   - **The `opteryx` workspace** — unbilled on `$properties`, so it will not
     appear in its own account's listing. `backfill_house_workspace_billing.py`
     fixed this in August 2026, but it fixed it in `workspaces/{name}`, which
     nothing reads any more.

   `ichnos` and `mitre` have records but no namespace — dropped, nothing to
   index, and they go with the record in step 6.
3. **`drop_workspace` deletes `$billing`.** Before anything reads the index,
   because a stale index is worse than no index.
4. **Readers cut over,** one at a time, each verifiable alone: the deactivation
   guard (cheapest, `limit(1)`), then `list_account_workspaces`, then
   `sole_owner_workspaces` onto grants, then — last, and watched for a full
   billing period — xb500's attribution map.
5. **`_get_workspace_or_404` reads `$properties`.** The user-visible fix lands
   here.
6. **Delete `workspaces/{name}`,** the module, and `RESERVED_MARKER`. Only once
   step 4's consumers have been green across a billing cycle.

The riskiest step is 4's last reader: it decides what customers are charged. It
wants its own verification — run both maps in parallel and diff them for a
period before switching, rather than cutting over and watching the invoices.

## Open questions

1. **Does anything read `workspaces/{name}` that greps cannot see?** The sweep
   covered `.py` and `.js` across the fleet and found the four consumers above.
   Dashboards, notebooks, BigQuery exports and hand-run scripts would not
   appear. Worth one pass over the Firestore read metrics for the collection
   before step 6 rather than an assumption.
2. **What is the right answer for a namespace with no billing account?** This
   design says "visible, unbilled, unpriced" because that is what xb500 already
   does. If the platform would rather those be *impossible*, that is a different
   change — an admission-control rule at creation — and it should be decided
   before the backfill in step 2, since the backfill is where they all surface.
3. **`since-ms` on the index** implies a rebill history nothing keeps today.
   Either it is genuinely useful (an audit of when a workspace changed payer) or
   it is a field that will be written once and never read. Decide before it
   ships, not after it has data in it.
