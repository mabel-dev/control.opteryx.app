"""The Google service account each Iceberg workspace has for itself.

Made when a catalog is bound, recorded through the real `opteryx_catalog.binding`, shown to
the owner, used by the connection tests, and deleted once no workspace records it. Google's
IAM API is a double that answers as it does.
"""

import datetime
import re

import pytest
import requests
from fastapi import FastAPI
from fastapi.testclient import TestClient

import app.routes.v1.workspace_catalog as catalog_routes
import app.routes.v1.workspace_google_accounts as account_routes
import app.workspace_google_accounts as accounts
import app.workspaces as workspaces
from app.auth import deps
from app.auth.deps import require_bearer_token

from tests.fakes import FakeFirestore

PROJECT = "opteryx-workspaces"
BIGLAKE = {
    "kind": "iceberg",
    "config": {
        "uri": "https://biglake.googleapis.com/iceberg/v1/restcatalog",
        "warehouse": "bl://projects/p/catalogs/c",
        "auth": {"type": "google"},
    },
}
ON_AWS = {
    "uri": "https://glue.us-east-1.amazonaws.com/iceberg",
    "warehouse": "111122223333",
    "aws": {"region": "us-east-1", "access-key-id": "AKIDEXAMPLE"},
}

app = FastAPI()
app.include_router(catalog_routes.router)
app.include_router(account_routes.router)
client = TestClient(app)


class IAM:
    """iam.googleapis.com, holding the accounts of one project, two to a page."""

    def __init__(self):
        self.accounts = {}
        self.fails = None

    def _answer(self, status, body):
        response = requests.Response()
        response.status_code = status
        response.json = lambda: body
        return response

    def post(self, url, json, timeout):
        assert url == f"https://iam.googleapis.com/v1/projects/{PROJECT}/serviceAccounts"
        # what Google accepts as an account id
        assert re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", json["accountId"])
        if self.fails:
            return self._answer(self.fails, {})
        email = f"{json['accountId']}@{PROJECT}.iam.gserviceaccount.com"
        self.accounts[email] = {"email": email, **json["serviceAccount"]}
        return self._answer(200, self.accounts[email])

    def get(self, url, params, timeout):
        start = int(params["pageToken"] or 0)
        page = {"accounts": list(self.accounts.values())[start : start + 2]}
        if start + 2 < len(self.accounts):
            page["nextPageToken"] = str(start + 2)
        return self._answer(200, page)

    def delete(self, url, timeout):
        found = self.accounts.pop(url.rpartition("/")[2], None)
        return self._answer(200 if found else 404, {})

    def add(self, email, description):
        self.accounts[email] = {"email": email, "displayName": "w", "description": description}


class Catalogs(FakeFirestore):
    """The catalogs database, read whole."""

    def collections(self):
        return [self.collection(name) for name in sorted({p.split("/")[0] for p in self._store})]

    def get_all(self, references):
        return [reference.get() for reference in references]


@pytest.fixture
def iam(monkeypatch):
    fake = IAM()
    monkeypatch.setattr(accounts, "_session", lambda: fake)
    monkeypatch.setenv(accounts.PROJECT_CONFIG, PROJECT)
    monkeypatch.setattr(accounts, "get_config", lambda key, default=None: PROJECT)
    return fake


@pytest.fixture
def db(monkeypatch):
    fake = Catalogs()
    monkeypatch.setattr(workspaces, "_get_firestore_client", lambda database=None: fake)
    monkeypatch.setattr(catalog_routes, "_get_firestore_client", lambda database=None: fake)
    monkeypatch.setattr(
        catalog_routes,
        "read_catalog_properties",
        lambda name: fake.collection(name).document("$properties").get().to_dict(),
    )
    return fake


@pytest.fixture(autouse=True)
def signed_in():
    catalog_routes._rate_calls.clear()

    def as_identity(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    as_identity("olive")
    yield as_identity
    app.dependency_overrides.clear()


def _workspace(db, name="acme"):
    db.seed(f"{name}/$properties", {"billing-account-id": "acct-1"})
    for identity, role in (("olive", "owner"), ("adam", "reader")):
        db.seed(
            f"{name}/$policies/access/{identity}",
            {"principal": identity, "role": role, "pattern": f"{name}.*"},
        )
    db.seed(
        "billing_accounts/acct-1/members/olive",
        {"identity": "olive", "role": "member", "status": "active"},
    )
    return f"/v1/workspaces/{name}/catalog"


def _properties(db, name="acme"):
    return db.collection(name).document("$properties").get().to_dict()


# ── made at bind, and shown ───────────────────────────────────────────────────


def test_binding_makes_the_account_and_shows_it_to_the_owner(db, iam, signed_in):
    url = _workspace(db)
    assert client.put(url, json=BIGLAKE).status_code == 200
    (email,) = iam.accounts
    assert "acme" not in email  # whoever reuses the name must not get its access
    shown = client.get(url).json()
    assert (shown["google_service_account"], shown["pending"]) == (email, True)

    signed_in("adam")
    shown = client.get(url).json()
    assert (shown["google_service_account"], shown["pending"]) == (None, True)


def test_an_account_is_made_once(db, iam):
    url = _workspace(db)
    for _ in range(2):
        assert client.put(url, json=BIGLAKE).status_code == 200
    # Nor again after the binding goes: what the customer granted still stands.
    db.collection("acme").document("$properties").update({"catalog": None})
    assert client.put(url, json=BIGLAKE).status_code == 200
    assert len(iam.accounts) == 1


def test_two_workspaces_never_share_an_account(db, iam):
    for name in ("acme", "zenith"):
        assert client.put(_workspace(db, name), json=BIGLAKE).status_code == 200
    made = {_properties(db, name)["google-service-account"] for name in ("acme", "zenith")}
    assert made == set(iam.accounts) and len(made) == 2


def test_workspace_creation_makes_one_too(db, iam):
    _workspace(db)
    body = catalog_routes.CatalogBindingRequest(**BIGLAKE)
    catalog_routes.validate_and_write_binding("acme", body, "olive")
    assert _properties(db)["google-service-account"] in iam.accounts


def test_a_catalog_on_aws_has_no_account(db, iam):
    _workspace(db)
    catalog_routes._ensure_google_account("acme", "iceberg", ON_AWS)
    catalog_routes._ensure_google_account("acme", "postgres", {})
    assert iam.accounts == {}
    assert "connection-pending" not in _properties(db)


@pytest.mark.parametrize("status", [403, 429, 503])
def test_nothing_is_bound_when_google_makes_no_account(db, iam, status):
    iam.fails = status
    response = client.put(_workspace(db), json=BIGLAKE)
    assert response.status_code == 502
    assert _properties(db) == {"billing-account-id": "acct-1"}


def test_nothing_is_bound_where_accounts_are_not_configured(db, iam, monkeypatch):
    monkeypatch.setattr(accounts, "get_config", lambda key, default=None: default)
    response = client.put(_workspace(db), json=BIGLAKE)
    assert response.status_code == 501
    assert _properties(db) == {"billing-account-id": "acct-1"}


# ── connection tests ──────────────────────────────────────────────────────────


@pytest.fixture
def opened(monkeypatch):
    """Whose account each test opened the catalog as; `answers` is what the catalog does."""
    seen = []

    class Metastore:
        answers = None

        def __init__(self, workspace, google_service_account, **config):
            seen.append(google_service_account)
            if Metastore.answers:
                raise Metastore.answers

        def list_collections(self):
            return []

    monkeypatch.setattr(catalog_routes, "_iceberg_metastore_class", lambda: Metastore)
    monkeypatch.setattr("app.catalog_probe.assert_safe_uri", lambda uri: None)
    seen_by = type("Opened", (), {"seen": seen, "catalog": Metastore})
    return seen_by


def test_a_workspace_is_pending_until_its_saved_settings_pass(db, iam, opened):
    url = _workspace(db)
    client.put(url, json=BIGLAKE)
    opened.catalog.answers = PermissionError("403 Forbidden")
    assert client.post(f"{url}/test").json()["error_code"] == "auth_failed"
    assert client.get(url).json()["pending"] is True

    opened.catalog.answers = None
    result = client.post(f"{url}/test").json()
    assert (result["ok"], result["conclusive"]) == (True, True)
    assert client.get(url).json()["pending"] is False
    assert set(opened.seen) == set(iam.accounts)


def test_an_owners_unsaved_settings_are_tested_as_the_workspaces_account(db, iam, opened):
    url = _workspace(db)
    client.put(url, json=BIGLAKE)
    body = {**BIGLAKE, "workspace": "acme"}
    assert client.post("/v1/catalog-connections/test", json=body).json()["ok"] is True
    assert opened.seen == list(iam.accounts)
    # Only what is saved can be shown to work.
    assert client.get(url).json()["pending"] is True


def test_nobody_else_can_test_with_a_workspaces_account(db, iam, opened, signed_in):
    client.put(_workspace(db), json=BIGLAKE)
    db.seed(
        "billing_accounts/acct-2/members/mallory",
        {"identity": "mallory", "role": "member", "status": "active"},
    )
    signed_in("mallory")
    body = {**BIGLAKE, "workspace": "acme"}
    assert client.post("/v1/catalog-connections/test", json=body).status_code == 404
    assert opened.seen == []


def test_a_google_catalog_cannot_be_tested_before_its_workspace_exists(db, iam, opened):
    _workspace(db)
    result = client.post("/v1/catalog-connections/test", json=BIGLAKE).json()
    assert (result["ok"], result["error_code"]) == (False, "no_google_account")
    assert opened.seen == [] and iam.accounts == {}


def test_gs_files_with_no_account_say_so(db, iam, opened, monkeypatch):
    """A catalog opened with a stored credential, whose files are at gs://."""
    from opteryx_iceberg import NoGoogleAccount

    class Table:
        def check_files(self):
            raise NoGoogleAccount("gs://lake/SENTINEL")

    monkeypatch.setattr(opened.catalog, "list_collections", lambda self: ["ns"])
    monkeypatch.setattr(opened.catalog, "list_datasets", lambda self, ns: ["t"], raising=False)
    monkeypatch.setattr(opened.catalog, "load_dataset", lambda self, name: Table(), raising=False)
    result = catalog_routes._probe_binding("iceberg", {"uri": "https://c"}, "stored", "draft", None)
    assert result["error_code"] == "no_google_account"


# ── deleted with the workspace ────────────────────────────────────────────────


def _made(hours_ago):
    when = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=hours_ago)
    return accounts._MADE + when.isoformat(timespec="seconds")


def test_only_accounts_no_workspace_records_are_deleted(db, iam):
    for name in ("acme", "dropped", "other"):
        client.put(_workspace(db, name), json=BIGLAKE)
    for account in iam.accounts.values():
        account["description"] = _made(hours_ago=48)
    gone = _properties(db, "dropped")["google-service-account"]
    db.collection("dropped").document("$properties").delete()  # DROP WORKSPACE
    iam.add("just-made@p", _made(hours_ago=0))
    iam.add("by-hand@p", "someone else's")

    result = accounts.delete_unused(db, "google-service-account")
    assert result == {"accounts": 5, "deleted": 1}
    assert gone not in iam.accounts and len(iam.accounts) == 4


def test_a_reused_workspace_name_gets_an_account_of_its_own(db, iam):
    """Whoever takes a dropped workspace's name gets nothing its last owner was granted."""
    client.put(_workspace(db), json=BIGLAKE)
    first = _properties(db)["google-service-account"]
    db.collection("acme").document("$properties").delete()  # DROP WORKSPACE
    client.put(_workspace(db), json=BIGLAKE)
    second = _properties(db)["google-service-account"]
    assert second != first and {first, second} == set(iam.accounts)

    for account in iam.accounts.values():
        account["description"] = _made(hours_ago=48)
    accounts.delete_unused(db, "google-service-account")
    assert set(iam.accounts) == {second}


def test_finding_no_workspaces_deletes_nothing(iam):
    """The wrong database would otherwise cost every customer their grants."""
    iam.add("ws-1@p", _made(hours_ago=48))
    with pytest.raises(RuntimeError, match="no workspaces"):
        accounts.delete_unused(Catalogs(), "google-service-account")
    assert len(iam.accounts) == 1


def test_the_cleanup_runs_only_for_its_scheduler(db, iam, monkeypatch):
    url = "/v1/internal/workspace-accounts/delete-unused"
    _workspace(db)
    config = {}
    monkeypatch.setattr(deps, "get_config", lambda key, default=None: config.get(key, default))

    def verify(token, audience):
        assert audience == f"https://control.opteryx.app{url}"
        return {"sub": token}

    monkeypatch.setattr(deps, "verify_google_identity", verify)
    as_ = lambda sub: client.post(url, headers={"Authorization": f"Bearer {sub}"}).status_code
    assert as_("123") == 403  # nobody is configured
    config["WORKSPACE_ACCOUNTS_CALLER_SUBS"] = "123"
    assert client.post(url).status_code == 401
    assert as_("456") == 403
    assert as_("123") == 200
