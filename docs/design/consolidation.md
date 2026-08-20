# Consolidating billing.opteryx and policy.opteryx into control.opteryx

Status: in progress — code merged and green, re-synced with both source repos
through `billing@58e76ec` / `policy@ba29711` (2026-08-18); not yet deployed or
cut over
Related: authenticate.opteryx `docs/design/idp-policy.md`

## Why

The two services were not split along a domain boundary. They were split along
a Firestore database boundary — `(default)` vs `catalogs` — and that boundary
had already been crossed in every direction:

- policy.opteryx read `(default)` directly for `auth_clients`/`users` (its age
  gate).
- authenticate.opteryx reads both databases directly.
- billing.opteryx called policy.opteryx over HTTP to bootstrap workspace grants.

So "each service owns its data" — the main reason to run them separately — was
already not true. Workspace was the clearest symptom: its existence,
`billing_account` and members lived in `workspaces/{name}` in `(default)` under
billing, while its access grants lived in `{workspace}/$policies/access` in
`catalogs` under policy. One concept, two services, two databases, one
cross-service HTTP call in the create path.

## What moved

| From | Module | Notes |
|---|---|---|
| billing | `routes/v1/accounts.py` | unchanged |
| billing | `routes/v1/members.py` | unchanged |
| billing | `routes/v1/payment_methods.py` | unchanged |
| billing | `routes/v1/invoices.py` | unchanged |
| billing | `routes/v1/workspaces.py` | genesis call collapsed, see below |
| billing | `billing_accounts.py`, `workspaces.py` | unchanged |
| policy | `routes/v1/access.py` | unchanged; keeps its `/v1/access` router prefix |
| policy | `routes/v1/health.py`, `models/policy.py` | unchanged |

`policy.opteryx`'s `app/keys.py` and `app/adapters/` were not carried over —
both were unreferenced there.

No route collisions: billing's modules declare full paths inline
(`/v1/accounts`, `/v1/invoices`, `/v1/workspaces`) and `access.py` mounts under
`APIRouter(prefix="/v1/access")`. The merged surface was 17 paths / 27
operations at the time of the merge; it is 23 paths / 35 operations now, after
the re-sync below and the sign-in-requirements routes. `/health` is excluded
from the schema and counted in neither figure.

## Shared modules

`config_client.py` and `docs.py` were byte-identical and were taken as-is.
`logging_utils.py` differed only in logger name (now `opteryx.control`). The
rest needed a decision:

| Module | Taken from | Why |
|---|---|---|
| `core.py` | billing | has `log_exception` and the pre-formatted logging calls; `_get_firestore_client(database=...)` already supports `catalogs` |
| `auth/deps.py` | billing | sets `claims["token_type"]`, and handles tuple as well as list `scope` values |
| `secret_store.py` | billing | eager imports + `lru_cache` rather than policy's lazy module-global |
| `middleware/audit.py` | policy | richer: extracts `sub` from the bearer token into the audit payload, prefers structured `logger.audit` |
| `middleware/cors.py` | merged | see below |

**CORS needed a real merge, not a pick.** billing's was config-driven with a
`*` default for methods; policy's had an explicit origin list (including
`docs.opteryx.app` for the "Try it live" widgets) and an explicit method list
that stopped at `DELETE`. Taking policy's verbatim would have broken
`PATCH /v1/accounts/{account_id}` and
`PATCH /v1/accounts/{account_id}/members/{identity}`, which came from billing
and had only ever been covered by its `*`. The merged config keeps policy's
explicit origin list and dev escape hatch, billing's `CORS_ALLOW_ORIGINS`
override, and names every method the combined surface actually serves.

## Behaviour changes

Only one, deliberate: **workspace creation no longer calls policy.opteryx over
HTTP.** `_call_policy_genesis` became `_bootstrap_genesis_policies`, which calls
`create_genesis_policies` directly and passes the caller's `claims` through.

Preserved:

- The age gate. `create_genesis_policies` still runs `_check_age_gate(claims)`
  and derives its own actor for the audit trail, so passing claims through
  gives exactly what forwarding the raw JWT gave.
- Ordering. Grants are still written before the `workspaces/{name}` document,
  so a failure between the two leaves grants for a workspace that does not
  exist — which confer nothing — rather than a workspace with no owner.
- 409-as-idempotent-retry.

Gone:

- The 502 branch. There is no socket to fail, so "could not reach
  policy.opteryx" is no longer a reachable state.
- The 4xx/5xx reconstruction from a response object. Status and detail are
  carried by the exception; a 5xx now propagates with its own status (e.g. the
  504 `create_genesis_policies` raises on a Firestore failure) instead of being
  rewritten to 502.
- The `Authorization` header parameter and its guard on `create_workspace`.
  It existed solely to forward the raw token.

## Tests

Both suites run in one process: 166 passing at the merge, 285 after the re-sync below.

Two collisions had to be resolved:

- `tests/fakes.py` existed in both with **incompatible APIs** — billing's takes
  positional `.where(field, op, value)` and has full document references with
  `.parent`/`.delete()`; policy's takes `filter=FieldFilter(...)` and has a
  lightweight path-only `_Ref`. Kept as `fakes.py` and `fakes_access.py` rather
  than rewriting test infrastructure mid-migration. Unifying them is a sensible
  follow-up, not a prerequisite.
- `test_smoke.py` existed in both, now `test_smoke_accounts.py` and
  `test_smoke_access.py`. billing's set
  `service.dependency_overrides[require_bearer_token]` at **module level and
  never cleared it**, which was harmless in a repo where nothing asserted on
  unauthenticated behaviour. In the merged service it leaks into
  `test_smoke_access.py`, which asserts 401 on the `/v1/access` routes. Now a
  scoped `autouse` fixture with teardown.

`test_create_workspace_reports_502_not_bare_500` was removed — it patched
`requests.post` and asserted a 502 naming policy.opteryx, and has no subject
now. A comment in place records why. Its sibling covering register.opteryx is
untouched: that call is still over HTTP.

## orso, retired

`orso` was a dependency of exactly one test. `tests/test_cloud_run_logging.py`
pinned the behaviour of `orso.logging`'s `GoogleLogger`, and `core.py`'s
`log_exception` existed to work around it: that class defined only
debug/info/warning/error/audit/alert, so `logger.exception()` raised
`AttributeError` from inside an exception handler, discarding the response the
handler was about to return and serving a bare 500.

But `logging_utils.py` in both source repos had already replaced
`orso.logging` with a stdlib logger, so `get_logger()` could no longer return a
`GoogleLogger` in any environment, and every comment describing the hazard was
stale. Removed together:

- the `orso` pin from `pyproject.toml`
- `core.py::log_exception`, replaced at both call sites
  (`members.py`, `workspaces.py`) with `logger.exception()`
- `test_google_logger_has_no_exception_method` and the `cloud_run_logger`
  fixture that swapped a real `GoogleLogger` into each module
- the `# noqa: BLE001` in `workspaces.py`, which was only needed because the
  blind `except` called `log_exception` rather than `logging.exception`
- the stale explanatory comments in `core.py` and `payment_methods.py`

The two tests in that file that assert *handler behaviour* — a 502 naming an
unreachable register.opteryx, and a workspace listing that drops an unreadable
row instead of failing whole — are worth keeping on their own merit and were
retained. The file is now `tests/test_except_block_logging.py`.

Verified by uninstalling `orso` from the virtualenv: not importable, 165 tests
pass, service boots.

## Structured logging

Only AUDIT records were structured. Every other level was rendered as
`timestamp | LEVEL | name | message` text, which Cloud Logging stores as
`textPayload` at DEFAULT severity — so application errors were invisible to
severity filters, alerting policies and Error Reporting.

`app/logging_utils.py` now emits single-line JSON for every level whenever
`K_SERVICE` is set (or `LOG_FORMAT=json`), keeping the readable text format
locally. Records carry `severity`, `message`,
`logging.googleapis.com/sourceLocation`, and — when the audit middleware has
read `X-Cloud-Trace-Context` — `logging.googleapis.com/trace`, so application
lines group under the request that produced them. `logger.exception()` puts
the traceback inside `message`, which is what Error Reporting needs in order to
group an error rather than record a string.

**Custom severity strings are a cross-service contract and are passed through
untouched.** An unrecognized `severity` survives into `jsonPayload.severity`
rather than being dropped, and the fleet relies on it: xb500.opteryx's
`transform_billing_logs.py` selects records with
`jsonPayload.severity == "BILLING"`, and audit records are marked `"AUDIT"` the
same way. Only ordinary log levels are mapped onto Cloud Logging's own
severities. Mapping the custom ones would have silently emptied a downstream
pipeline.

## Sign-in requirements (idp_policy)

The first slice of authenticate.opteryx's `docs/design/idp-policy.md` §8 now
exists here: `app/idp_policy.py` (schema, `AuthContext`, `evaluate()`, the
`idp_bound` fail-closed resolution) plus `app/routes/v1/idp_policy.py` and
`app/routes/v1/domains.py`.

Enforcement still lives in authenticate.opteryx and is **not written yet** —
this service owns the policy document and who may change it. Phase 0 of the
design (verify the Microsoft `id_token`, add a nonce, capture
`tid`/`oid`/`amr`/`auth_time`) remains the prerequisite for anything here
having an effect.

## Re-sync with the source repos (2026-08-20)

Both source repos kept taking commits after the merge, and only the 2026-08-12
ones were carried across at the time. Everything from `billing@a40cb6e`
(2026-08-13) through `billing@58e76ec` (2026-08-18), and `policy@ba29711`
(2026-08-17), is now ported. What moved:

**Plan resolution** (`billing@a40cb6e`). `app/billing_accounts.py` gains
`PLAN_*`/`LIMITED_PLANS`/`HOUSE_ACCOUNT_ID`, `plan_is_limited()` and
`effective_plan()`. Taken verbatim — the file was byte-identical to its merge
baseline, so there was nothing to reconcile.

**Catalog provisioning** (`billing@828e4dc`, `billing@58e76ec`).
`app/workspaces.py` gains `provision_catalog_namespace`,
`read_catalog_properties`, `release_catalog_namespace` and
`CatalogProvisioningFailed`, and loses the whole soft-delete apparatus
(`WorkspaceDeleted`, `call_lifecycle_method`, the `include_deleted` fallback)
— `DROP WORKSPACE` replaced that model. Also taken verbatim, same reason.

**Workspace creation, reordered** (`billing@828e4dc`, `billing@0cdfa31`,
`billing@58e76ec`). This is the only file that needed a real three-way merge,
because it is the file this consolidation had already changed. Upstream
rewrote `create_workspace` around a three-write order — catalog namespace,
billing document, then grants — with `_rollback_partial_create` compensating
the two reversible writes, so a half-finished create can be recognized and
finished by a retry rather than stranding the name (billing-test-suite's
`billtestws`). That structure is adopted whole; what stays this service's own
is the genesis call: it is still `_bootstrap_genesis_policies` in-process, not
an HTTP POST. The translation is one-for-one — the branches that read
`genesis_resp.status_code` now read `exc.status_code` off the `HTTPException`
`create_genesis_policies` raises:

| Upstream | Here |
|---|---|
| `409` → rollback-or-idempotent-success | unchanged, off `exc.status_code` |
| `4xx` → rollback, propagate status/detail | unchanged, off the exception |
| `5xx` → keep both records, `502` | keep both records, propagate the raised status (`504` from a Firestore failure); there is no gateway to report as bad |
| unreachable → `502` | not reachable in-process |

The DELETE/restore lifecycle routes upstream removed are removed here too.

**User lookup** (`policy@ba29711`). `_lookup_user_record` in
`app/routes/v1/access.py` now reads `clients/{id}` first, falls back to
`auth_clients`, and resolves an email through a `collection_group` query over
`identities` subcollections — `users` is gone. Taken verbatim along with its
`tests/fakes.py` changes, which land here in `tests/fakes_access.py`.

**Tests.** `tests/test_workspaces_endpoints.py` needed the same genesis
translation as the route: upstream's `patch("...requests.post", ...)` becomes
`patch(GENESIS, _genesis_raising(...))`. Two upstream tests changed name and
meaning rather than being dropped —
`test_create_leaves_both_local_records_after_a_genesis_5xx` asserts the
inverse of what the old 502 test asserted, and
`test_retry_after_an_uncertain_genesis_failure_completes_the_workspace` covers
the strand end to end.

**Also carried over**, having been left behind by the original merge:
`scripts/reserve_workspace_names.py`, `scripts/backfill_house_workspace_billing.py`,
`scripts/check_deps.sh`, policy's `scripts/bulk_policy_update.py`, and
billing's `docs/design/` (`api-v2.md`, `rate-cards.md`,
`rate-card-implementation-notes.md`, `implementation-tickets.md`,
`web-ui-ticket.md`) — the ported code references several of these by path.

`opteryx-catalog` is pinned to `>=0.4.96` to match, for `create_if_missing`.

**The source repos should now be frozen.** Every commit either of them takes
is another one of these merges, and the workspace-create path has already been
reconciled twice.

## Known loose ends

- Inherited ruff findings (~210, mostly `UP006`/`UP045` typing modernisation
  and `I001` import style) came over from both source repos. Not addressed
  here; cleaning them is its own change with its own diff to review.

## Cutover

Done, 2026-08-20. `control.opteryx.app` serves commit `e2686da`; verified
against production with authenticated read-only calls returning identical
results from control and both old hosts before the switch. Clients (web.opteryx,
terraform-provider-opteryx, the two test suites, docs.opteryx's API-doc
generator) now address `control.opteryx.app`. Steps 4 and 5 were collapsed
into a hard cutover rather than an alias period — see below. The order that was
planned:

1. Deploy control.opteryx to Cloud Run. Both old services stay live and
   authoritative.
2. Point `control.opteryx.app` at it. Verify against production data with reads
   only.
3. Move writes: web.opteryx and the terraform provider switch base URL. Both
   old services still answer.
4. ~~Keep `billing.opteryx.app` and `policy.opteryx.app` as permanent aliases to
   the same Cloud Run service, so existing clients and any customer scripts
   keep working indefinitely.~~ **Superseded.** The old hostnames were killed
   on 2026-08-20 rather than aliased — a deliberate call, taken once every
   in-fleet client had been switched and verified. A permanent alias is
   permanent maintenance: two extra names to keep mapped, to remember when
   reasoning about traffic, and to explain to whoever reads this next. The
   price is that the failure mode is hard — they resolve but 404 on every
   path, so anything still addressing them is broken outright, with no grace
   period and no fallback. That is the intended behaviour, not an oversight:
   a caller that has not been migrated should find out immediately.
5. ~~Retire the old deployments once traffic on the old hostnames is zero.~~
   Done at the same time, for the same reason.

Both services read and write the same Firestore documents, so steps 1–3 are
genuinely safe to run concurrently — there is no data migration, only a change
in which process holds the connection.

## Not in this service

- **Token issuance** stays in authenticate.opteryx. `iss` is
  `https://authenticate.opteryx.app`, baked into every minted token and
  validated downstream (odata rejects on `iss` mismatch). Moving it is a
  coordinated fleet change with token-validation breakage as the failure mode.
  PAT management is control-plane work that could later be served here on the
  `control` hostname while `/token`, `/auth/*` and `/.well-known/*` stay on the
  issuer host — one service, two hostnames.
- **Commerce** (`payment_methods.py`, `invoices.py`) is here for now but is the
  natural thing to split out next: PCI-adjacent, different change cadence,
  different compliance surface from tenancy.
