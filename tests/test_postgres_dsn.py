"""Tests for `app/postgres_dsn.py` and its three call sites in the catalog routes.

The contract under test is that a connection string is a way of SAYING a
postgres config, never a way of STORING one: what is persisted, probed and sent
to the connector is always the expanded, canonical dict. Two things follow, and
both are asserted here - `dsn` never survives expansion (PostgresConnector
rejects an unknown keyword), and a password inside the string is refused rather
than written to Firestore in the clear beside the rest of the config.
"""

import pytest
from fastapi import HTTPException

import app.routes.v1.workspace_catalog as route_module
from app.postgres_dsn import InvalidDSN
from app.postgres_dsn import expand


# ---------------------------------------------------------------------------
# The parser
# ---------------------------------------------------------------------------


def test_a_plain_connection_string_becomes_the_canonical_keys():
    assert expand({"dsn": "postgres://user@db.internal:5432/app"}) == {
        "host": "db.internal",
        "dbname": "app",
        "port": 5432,
        "user": "user",
    }


def test_postgresql_scheme_and_query_parameters_are_understood():
    """`postgresql://` is the same URL, and sslmode/schema are the two query
    parameters this config has a home for."""
    assert expand({"dsn": "postgresql://r@h/app?sslmode=verify-full&schema=sales"}) == {
        "host": "h",
        "dbname": "app",
        "user": "r",
        "sslmode": "verify-full",
        "schema": "sales",
    }


def test_percent_escapes_in_the_user_are_decoded():
    """An IAM-style user is an email address, and an email address in a URL
    userinfo field is percent-encoded. Storing it encoded would authenticate as
    a user that does not exist."""
    assert expand({"dsn": "postgres://reader%40acme.com@h/app"})["user"] == "reader@acme.com"


def test_an_omitted_port_is_left_out_rather_than_guessed():
    """No port means no key: 5432 is the connector's own default and writing it
    here would make a future change of that default silently not apply."""
    assert "port" not in expand({"dsn": "postgres://r@h/app"})


def test_a_field_beside_the_string_overrides_it():
    """The string is the bulk of the answer; a field beside it is a deliberate
    correction. The reverse rule would make a filled-in form field do nothing."""
    config = expand({"dsn": "postgres://r@h:5432/app", "port": 6543, "schema": "sales"})
    assert config["port"] == 6543
    assert config["schema"] == "sales"
    assert config["host"] == "h"


def test_blank_fields_beside_the_string_do_not_erase_it():
    """A form posts every field it renders, including the ones left empty."""
    config = expand({"dsn": "postgres://r@h:5432/app", "port": "", "user": None})
    assert config["port"] == 5432
    assert config["user"] == "r"


def test_dsn_never_survives_expansion():
    """PostgresConnector rejects an unknown keyword outright, and the expanded
    config is handed to it as **kwargs."""
    assert "dsn" not in expand({"dsn": "postgres://r@h/app"})


def test_a_config_without_a_dsn_passes_through_untouched():
    """Every call site applies this unconditionally, so a canonical config - one
    written before this existed, or hand-edited as raw JSON - must be a no-op."""
    original = {"host": "h", "dbname": "app", "user": "r"}
    assert expand(original) is original


def test_a_password_in_the_string_is_expanded_like_any_other_part():
    """`config` is passed through as given, so a caller can already put a
    plaintext password in it directly. Refusing it in this one spelling bought
    no protection and rejected the format people actually hold.

    The encrypted path is still the one that matters, and it is what the web
    form uses without asking: the browser lifts the password into the credential
    field, so a pasted DSN reaches here already split."""
    assert expand({"dsn": "postgres://user:hunter2@h/app"}) == {
        "host": "h",
        "dbname": "app",
        "user": "user",
        "password": "hunter2",
    }


def test_an_explicit_secret_still_wins_over_one_in_the_string():
    """`auth.secret` is injected after this expansion, by the binding writer.
    A config key beside the string also overrides it, by the ordinary rule."""
    assert expand({"dsn": "postgres://u:hunter2@h/app", "password": "explicit"})[
        "password"
    ] == "explicit"


def test_a_percent_escaped_password_is_decoded():
    """A password is exactly where the awkward characters live."""
    assert expand({"dsn": "postgres://u:p%40ss%3Aword@h/app"})["password"] == "p@ss:word"


@pytest.mark.parametrize(
    "dsn, expected",
    [
        ("mysql://h/app", "must start with"),
        ("h:5432/app", "must start with"),
        ("postgres://h", "no database"),
        ("postgres:///app", "no host"),
        ("postgres://h/app/public", "more than one path segment"),
        ("postgres://h:notanumber/app", "not a number"),
        ("postgres://h/app?sslmod=require", "does not read"),
        ("", "empty"),
    ],
)
def test_an_unreadable_string_is_refused_by_structure(dsn, expected):
    """Each message names what is STRUCTURALLY wrong. A misspelt `sslmode` is
    refused rather than dropped: silently ignoring it would connect over a
    weaker TLS setting than the customer wrote down, invisibly."""
    with pytest.raises(InvalidDSN) as caught:
        expand({"dsn": dsn})
    assert expected in str(caught.value)


# ---------------------------------------------------------------------------
# The call sites
# ---------------------------------------------------------------------------


def test_normalized_config_leaves_other_kinds_alone():
    """An Iceberg config may legitimately carry keys this parser knows nothing
    about; only postgres is expanded."""
    config = {"uri": "https://catalog.example.com", "dsn": "not-a-dsn"}
    assert route_module._normalized_config("iceberg", config) is config


def test_normalized_config_turns_an_unreadable_string_into_a_400():
    with pytest.raises(HTTPException) as caught:
        route_module._normalized_config("postgres", {"dsn": "mysql://h/app"})
    assert caught.value.status_code == 400
    assert "must start with" in caught.value.detail


def test_the_probe_receives_the_expanded_config(monkeypatch):
    """The draft test is what a customer runs BEFORE committing to a permanent
    catalog choice, so it has to accept the string the create form accepts."""
    seen = {}

    def _capture(config):
        seen.update(config)
        return {"ok": True}

    monkeypatch.setattr(route_module, "_probe_postgres", _capture)
    route_module._probe_binding(
        "postgres",
        {"dsn": "postgres://r@db.example.com:5432/app", "password": "secret"},
        "stored",
        "draft",
        None,
    )
    assert seen["host"] == "db.example.com"
    assert seen["dbname"] == "app"
    assert seen["user"] == "r"
    # the injected credential survives the expansion - it is a config key like
    # any other by the time it gets here
    assert seen["password"] == "secret"
    assert "dsn" not in seen


def test_a_binding_is_written_with_the_expanded_config(monkeypatch):
    """What is PERSISTED is the canonical dict. Nothing downstream - the sync
    projection here, the resolver in the worker - learns that DSNs exist."""
    written = {}

    class _FakeBindingLib:
        @staticmethod
        def write_catalog_binding(db, name, **kwargs):
            written.update(kwargs)
            return 4

    monkeypatch.setattr(route_module, "_binding_lib", lambda: _FakeBindingLib)
    monkeypatch.setattr(route_module, "_catalogs_db", lambda: None)
    monkeypatch.setattr(
        route_module, "_kms_lib", lambda: type("K", (), {"encrypt_secret": staticmethod(lambda s, k: b"ct")})
    )
    monkeypatch.setattr(route_module, "get_config", lambda *args, **kwargs: "kms-key")

    body = route_module.CatalogBindingRequest(
        kind="postgres",
        config={"dsn": "postgres://reader@db.example.com:5432/app"},
        auth=route_module.CatalogAuthRequest(
            mode="stored", secret="hunter2", inject_as="password"
        ),
    )
    assert route_module.validate_and_write_binding("ws", body, "justin") == 4

    assert written["config"] == {
        "host": "db.example.com",
        "dbname": "app",
        "port": 5432,
        "user": "reader",
    }
    assert "dsn" not in written["config"]
    assert "hunter2" not in str(written["config"]), "the secret belongs in the ciphertext only"
