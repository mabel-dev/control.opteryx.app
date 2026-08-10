# Consolidating billing.opteryx and policy.opteryx into control.opteryx

Status: in progress — code merged and green, not yet deployed or cut over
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
`APIRouter(prefix="/v1/access")`. The merged surface is 17 paths / 27
operations, plus `/health` (excluded from the schema).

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

Both suites run in one process: 166 passing.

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

## Known loose ends

- Inherited ruff findings (~210, mostly `UP006`/`UP045` typing modernisation
  and `I001` import style) came over from both source repos. Not addressed
  here; cleaning them is its own change with its own diff to review.

## Cutover

Not started. Order matters:

1. Deploy control.opteryx to Cloud Run. Both old services stay live and
   authoritative.
2. Point `control.opteryx.app` at it. Verify against production data with reads
   only.
3. Move writes: web.opteryx and the terraform provider switch base URL. Both
   old services still answer.
4. Keep `billing.opteryx.app` and `policy.opteryx.app` as permanent aliases to
   the same Cloud Run service, so existing clients and any customer scripts
   keep working indefinitely.
5. Retire the old deployments once traffic on the old hostnames is zero.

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
