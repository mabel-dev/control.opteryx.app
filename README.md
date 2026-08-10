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
| `/v1/accounts/{id}/idp-policy` | Sign-in requirements | new |
| `/v1/accounts/{id}/idp-policy/preview` | Who a candidate policy would admit | new |
| `/v1/accounts/{id}/idp-policy/denials` | Recent refused sign-ins | new |
| `/v1/accounts/{id}/domains` | Claimed email domains | new |
| `/v1/invoices` | Invoices | billing.opteryx |
| `/v1/workspaces` | Workspace lifecycle | billing.opteryx |
| `/v1/access/workspace/{ws}/...` | Access grants | policy.opteryx |
| `/health` | Health check | policy.opteryx |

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

- **access policies** - `[role, pattern]` grants over workspaces and datasets
  (`/v1/access`)
- **sign-in requirements** - which identity providers an account accepts
  (`/v1/accounts/{id}/idp-policy`)

`idp_policy` remains the internal identifier only.
