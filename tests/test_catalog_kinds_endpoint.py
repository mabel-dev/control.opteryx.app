"""`GET /v1/catalog-kinds` - the descriptor, and the rule that it never 501s.

WORKSPACE-CATALOG-DESIGN.md 2.3. This route is what REPORTS a deployment's
missing pieces, so the one thing it must never do is fail the way the routes
it describes fail.
"""

import re

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.catalog_kinds import router
import app.routes.v1.catalog_kinds as route_module
from app.routes.v1 import workspace_catalog

app = FastAPI()
app.include_router(router)
client = TestClient(app)


@pytest.fixture(autouse=True)
def as_caller():
    app.dependency_overrides[require_bearer_token] = lambda: {"sub": "olive"}
    yield
    app.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def deployment(monkeypatch):
    """Pin every capability probe, so these test the REPORT, not this venv."""

    def _set(
        binding=True,
        kms=True,
        kms_key=True,
        stub=True,
        iceberg=True,
        postgres=True,
        aws=True,
        identity=None,
    ):
        monkeypatch.setattr(route_module, "_has_binding_lib", lambda: binding)
        monkeypatch.setattr(route_module, "_has_kms_lib", lambda: kms)
        monkeypatch.setattr(route_module, "_kms_key", lambda: "projects/k" if kms_key else None)
        monkeypatch.setattr(route_module, "_has_stub_lib", lambda: stub)
        monkeypatch.setattr(route_module, "_has_iceberg", lambda: iceberg)
        monkeypatch.setattr(route_module, "_has_postgres", lambda: postgres)
        monkeypatch.setattr(route_module, "_has_aws", lambda: aws)
        monkeypatch.setattr(
            route_module, "get_config", lambda key, default=None: identity or default
        )

    _set()
    return _set


def test_descriptor_carries_the_kinds_and_their_form_shape(deployment):
    body = client.get("/v1/catalog-kinds").json()
    kinds = {entry["kind"]: entry for entry in body["kinds"]}
    assert "iceberg" in kinds
    iceberg = kinds["iceberg"]
    assert iceberg["label"] == "Apache Iceberg"
    paths = [field["path"] for field in iceberg["fields"]]
    assert "uri" in paths and "warehouse" in paths
    # A dotted path, because config is an arbitrary nested dict.
    assert any("." in path for path in paths)
    assert {mode["mode"] for mode in iceberg["auth_modes"]} == {"ambient", "stored"}


def test_known_catalog_kinds_is_derived_from_the_descriptor():
    """The one table, not two. `workspace_catalog.py` validates names against
    exactly what this route advertises."""
    from app.routes.v1.workspace_catalog import KNOWN_CATALOG_KINDS

    assert KNOWN_CATALOG_KINDS == tuple(e["kind"] for e in route_module.CATALOG_KINDS)


def test_reserved_and_sensitive_keys_are_reported(deployment):
    body = client.get("/v1/catalog-kinds").json()
    assert body["reserved_config_keys"] == ["workspace", "connector", "prefix"]
    assert "token" in body["sensitive_config_keys"]


def test_all_capabilities_available_on_a_complete_deployment(deployment):
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert all(caps[name]["available"] for name in caps)


@pytest.mark.parametrize(
    "gap, expected_reason",
    [
        ({"kms": False}, "no_kms_library"),
        ({"kms_key": False}, "no_kms_key"),
    ],
)
def test_stored_credentials_reports_why_it_is_unavailable(deployment, gap, expected_reason):
    deployment(**gap)
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert caps["stored_credentials"]["available"] is False
    assert caps["stored_credentials"]["reason"] == expected_reason
    assert caps["stored_credentials"]["message"]


def test_a_library_too_old_closes_own_catalog(deployment):
    deployment(binding=False)
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert caps["own_catalog"]["available"] is False
    # ...and stored credentials cannot be available without it.
    assert caps["stored_credentials"]["available"] is False


def test_no_catalog_client_closes_both_diagnostics(deployment):
    # Both clients absent: either one alone keeps the connection test meaningful,
    # since the per-kind refusal lives in `_probe_binding`, not in this flag.
    deployment(iceberg=False, postgres=False)
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert caps["test_connection"]["available"] is False
    assert caps["dataset_list_sync"]["available"] is False


def test_missing_stub_library_closes_only_the_sync(deployment):
    deployment(stub=False)
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert caps["test_connection"]["available"] is True
    assert caps["dataset_list_sync"]["available"] is False


def test_the_route_never_501s_however_bare_the_deployment(deployment):
    """The point of the route: it reports the gaps rather than becoming one."""
    deployment(
        binding=False, kms=False, kms_key=False, stub=False, iceberg=False, postgres=False
    )
    response = client.get("/v1/catalog-kinds")
    assert response.status_code == 200
    caps = response.json()["capabilities"]
    assert not any(caps[name]["available"] for name in caps)


def test_ambient_identity_is_reported_when_configured(deployment):
    deployment(identity="worker@opteryx-prod.iam.gserviceaccount.com")
    body = client.get("/v1/catalog-kinds").json()
    assert body["ambient_identity"] == "worker@opteryx-prod.iam.gserviceaccount.com"


def test_ambient_identity_is_omitted_rather_than_null(deployment):
    """A UI checks presence; a null would render as an identity named 'null'."""
    assert "ambient_identity" not in client.get("/v1/catalog-kinds").json()


def test_the_descriptor_is_cacheable_and_revalidates(deployment):
    first = client.get("/v1/catalog-kinds")
    assert first.headers["Cache-Control"] == "private, max-age=300"
    etag = first.headers["ETag"]
    assert etag

    again = client.get("/v1/catalog-kinds", headers={"If-None-Match": etag})
    assert again.status_code == 304


def test_the_etag_changes_when_a_capability_changes(deployment):
    before = client.get("/v1/catalog-kinds").headers["ETag"]
    deployment(kms_key=False)
    after = client.get("/v1/catalog-kinds").headers["ETag"]
    assert before != after


def test_descriptor_offers_postgres_with_a_stored_password_only(deployment):
    """PostgreSQL is a real, selectable kind. Its credential is always stored
    and always injected at `password` - the connector authenticates with one, so
    there is no ambient form of this binding to offer and no other keyword the
    secret could reach."""
    body = client.get("/v1/catalog-kinds").json()
    kinds = {entry["kind"]: entry for entry in body["kinds"]}
    assert "postgres" in kinds
    postgres = kinds["postgres"]
    assert postgres["label"] == "PostgreSQL"

    paths = [field["path"] for field in postgres["fields"]]
    assert paths == ["dsn", "host", "port", "dbname", "user", "sslmode", "schema"]

    modes = {mode["mode"] for mode in postgres["auth_modes"]}
    assert modes == {"stored"}, "an ambient postgres binding has no password to connect with"

    stored = postgres["auth_modes"][0]
    assert stored["inject_as_default"] == "password"
    assert stored["inject_as_custom"] is False
    assert [option["path"] for option in stored["inject_as_options"]] == ["password"]

    # One mode, one destination, no custom path: the three facts the form reads
    # to render the password as an ordinary field beside `user` rather than as
    # an "Authentication" section asking a question with one answer. `after`
    # is where it sits, and must name a field that exists.
    option = stored["inject_as_options"][0]
    assert option["after"] == "user"
    assert option["after"] in paths


def test_postgres_field_paths_match_the_connector_keywords(deployment):
    """Every field is a PostgresConnector constructor keyword. The connector
    rejects an unknown one outright, so a typo here is a binding that cannot be
    resolved at query time - and that failure would land on the customer, far
    from this table."""
    body = client.get("/v1/catalog-kinds").json()
    postgres = next(e for e in body["kinds"] if e["kind"] == "postgres")
    # The connector's own signature, mirrored: opteryx/connectors/postgres_connector.py
    connector_keywords = {
        "host", "dbname", "user", "password", "port", "sslmode", "schema",
        "timeout_s", "preserve_sql_case",
    }
    for field in postgres["fields"]:
        if field["path"] == "dsn":
            # The one exception, and the reason it is safe: control EXPANDS a
            # dsn into connector keywords (app/postgres_dsn.py) before the
            # config is stored or connected, so the key itself never reaches
            # the constructor. `expands` is what tells a form that.
            assert set(field["expands"]) <= connector_keywords
            continue
        assert field["path"] in connector_keywords, field["path"]


def test_either_client_alone_keeps_the_connection_test_available(deployment):
    """A deployment with only the PostgreSQL client can still test a PostgreSQL
    connection. The flag says whether ANY kind can be tested; `_probe_binding`
    answers `unsupported` for a kind this deployment cannot open."""
    deployment(iceberg=False, postgres=True)
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert caps["test_connection"]["available"] is True

    deployment(iceberg=True, postgres=False)
    caps = client.get("/v1/catalog-kinds").json()["capabilities"]
    assert caps["test_connection"]["available"] is True


def test_firestore_is_a_house_kind_and_never_a_creation_choice(deployment):
    """Bound by hand, so the chooser (which reads `kinds`) never offers it; the
    editor still needs its form, so it is described under `house_kinds`."""
    body = client.get("/v1/catalog-kinds").json()
    assert "firestore" not in {entry["kind"] for entry in body["kinds"]}
    house = {entry["kind"]: entry for entry in body["house_kinds"]}
    firestore = house["firestore"]
    assert [field["path"] for field in firestore["fields"]] == ["project", "database", "collections"]
    assert {mode["mode"] for mode in firestore["auth_modes"]} == {"ambient", "stored"}
    stored = next(mode for mode in firestore["auth_modes"] if mode["mode"] == "stored")
    # The connector's own keyword - nothing else reaches it.
    assert [option["path"] for option in stored["inject_as_options"]] == ["credentials"]
    assert stored["inject_as_custom"] is False


def test_house_kinds_stay_out_of_known_catalog_kinds():
    from app.routes.v1.workspace_catalog import KNOWN_CATALOG_KINDS

    assert "firestore" not in KNOWN_CATALOG_KINDS
    assert route_module.AUTH_MODES_BY_KIND["firestore"] == ("ambient", "stored")


@pytest.mark.parametrize(
    "provider, filled",
    [
        ("glue", {"aws.region": "eu-west-2", "warehouse": "111122223333"}),
        ("s3tables", {"warehouse": "arn:aws:s3tables:eu-west-2:111122223333:bucket/lake"}),
    ],
)
def test_an_aws_form_makes_settings_the_engine_accepts(deployment, provider, filled):
    """Filled in as the website fills it, the binding passes opteryx-iceberg's own check."""
    from opteryx_iceberg import check_tenant_properties
    from opteryx_iceberg.aws import signing_service

    iceberg = next(
        e for e in client.get("/v1/catalog-kinds").json()["kinds"] if e["kind"] == "iceberg"
    )
    entry = next(p for p in iceberg["providers"] if p["provider"] == provider)
    values = {**filled, "aws.access-key-id": "AKIDEXAMPLE"}
    for field in entry["fields"]:
        if "pattern" in field:
            match = re.fullmatch(field["pattern"], values[field["path"]])
            assert match, field["path"]
            values.update(zip(field.get("fills", []), match.groups()))
    values["uri"] = entry["derives"]["uri"].replace("{aws.region}", values["aws.region"])
    (mode,) = entry["auth_modes"]
    values[mode["inject_as_default"]] = "stored-credential"

    properties = {}
    for path, value in values.items():
        workspace_catalog._inject(properties, path, value)
    check_tenant_properties("rest", properties)
    assert signing_service(properties) == provider


def test_the_region_pattern_is_the_engines():
    from opteryx.connectors.io_systems.workspace_s3_filesystem import COMMERCIAL_REGION

    assert route_module._AWS_REGION == COMMERCIAL_REGION.pattern


def test_aws_catalogs_are_not_offered_where_they_cannot_be_opened(deployment):
    deployment(aws=False)
    kinds = client.get("/v1/catalog-kinds").json()["kinds"]
    assert not any("providers" in entry for entry in kinds)
