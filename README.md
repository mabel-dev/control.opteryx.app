# control.opteryx

The Opteryx control plane: everything about *who exists, what they can reach,
and who pays for it*. Served at `https://control.opteryx.app`.

This service is the merge of the former `billing.opteryx` and `policy.opteryx`.
See [docs/design/consolidation.md](docs/design/consolidation.md) for why, what
moved, and the cutover plan.

## Surface

| Path | Concern | Origin |
|---|---|---|
| `/v1/accounts` | Billing accounts | billing.opteryx |
| `/v1/accounts/{id}/members` | Account membership and invites | billing.opteryx |
| `/v1/accounts/{id}/payment-methods` | Payment methods (Stripe) | billing.opteryx |
| `/v1/accounts/{id}/payments` | One-off payments | billing.opteryx |
| `/v1/accounts/{id}/workspaces` | Workspaces on an account | billing.opteryx |
| `/v1/accounts/{id}/service-accounts` | Machine identities on an account, and the plan's quota | new |
| `/v1/accounts/{id}/idp-policy` | Sign-in requirements | new |
| `/v1/accounts/{id}/idp-policy/preview` | Who a candidate policy would admit | new |
| `/v1/accounts/{id}/idp-policy/denials` | Recent refused sign-ins | new |
| `/v1/accounts/{id}/domains` | Claimed email domains | new |
| `/v1/invoices` | Invoices | billing.opteryx |
| `/v1/workspaces/{name}` | Workspace creation | billing.opteryx |
| `/v1/workspaces/{name}/properties` | Workspace guard flags | billing.opteryx |
| `/v1/access/workspace/{ws}/genesis` | A new workspace's first access grants | policy.opteryx |
| `/v1/notifications` | The bell feed in the Studio status bar | authenticate.opteryx |
| `/v1/notifications/read-all` | Mark the whole feed read | authenticate.opteryx |
| `/v1/notifications/{id}/read` | Mark one notification read | authenticate.opteryx |
| `/v1/notifications/{id}/dismiss` | Drop one notification from the feed | authenticate.opteryx |
| `/v1/internal/notifications` | Service-to-service write into one feed | authenticate.opteryx |
| `/health` | Health check | policy.opteryx |

31 paths / 44 operations, plus `/health` (excluded from the schema). The
internal notification write is `x-docs-public: false`, so the exported public
schema is one path smaller: 30 paths / 43 operations.

Access *administration* has no route here either, beyond the genesis
bootstrap. It is `GRANT`/`REVOKE`/`SHOW GRANTS ON`, SQL statements against
opteryx-core applied by `opteryx_access` -- the same library this service
already defers to for who may administer what.

Workspace *deletion* has no route here. It is `DROP WORKSPACE`, a SQL
statement against opteryx-core, and the soft-delete lifecycle it replaced
(`DELETE /v1/workspaces/{name}`, `POST /v1/workspaces/{name}/restore`) is
gone from this surface.

The notification feed moved here from `authenticate.opteryx` because a bell
feed authenticates nothing: it is account-scoped state about what happened to
you, and three of its five kinds (`account.created`, `grant.added`,
`grant.revoked`) are produced in this service. See `app/notifications.py`.

Not here, deliberately:

- **Token issuance** stays in `authenticate.opteryx`. The `iss` claim is
  `https://authenticate.opteryx.app` and is validated by every downstream
  service; moving it is a coordinated fleet change with token-validation
  breakage as the failure mode.
- **The data plane** (odata, flight, worker) has a different scaling and
  latency profile and stays on its own hosts.

## Local development

```bash
make install
make run          # http://localhost:8889
```

```bash
pytest
```

## Naming

"Control plane" contrasts with the data plane, which this fleet actually has.
Note that "policy" now means two distinct things in the product, and the
customer-facing terms are deliberately different:

- **access policies** - `[role, pattern]` grants over workspaces and datasets.
  Administered in SQL (`GRANT`/`REVOKE`/`SHOW GRANTS ON`); the only endpoint
  here is `/v1/access/workspace/{ws}/genesis`, the bootstrap that gives a
  brand-new workspace its first owners.
- **sign-in requirements** - which identity providers an account accepts
  (`/v1/accounts/{id}/idp-policy`)

`idp_policy` remains the internal identifier only.
