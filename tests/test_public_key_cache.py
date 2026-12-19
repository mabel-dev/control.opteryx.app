"""The public keys a verifier holds for a kid.

`load_public_keys` caches keys it found, never a miss: a miss for a new day's
kid must not make the instance reject that day's tokens until it restarts.

And it holds every enabled version of `<kid>-public`, not one. On 2026-12-16
and 2026-12-19 racing authenticate instances each wrote a version of the
day's key; authenticate signs with the oldest, while this service read only
the newest, so every token failed with "Invalid token".
"""

import datetime
import json
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import secret_store

KID = "20261219"


@pytest.fixture(autouse=True)
def _empty_cache():
    secret_store.load_public_keys.cache_clear()
    yield
    secret_store.load_public_keys.cache_clear()


def _keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    pub = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return priv, pub


class _FakeSecretManager:
    def __init__(self):
        self.versions = []
        self.lists = 0

    def add(self, pem, state="ENABLED", kid=KID):
        n = len(self.versions) + 1
        # Exactly as authenticate.opteryx's store_key writes it.
        expires = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
        ).isoformat() + "Z"
        self.versions.append(
            SimpleNamespace(
                name=f"projects/p/secrets/{KID}-public/versions/{n}",
                create_time=n,
                state=SimpleNamespace(name=state),
                payload=json.dumps({"kid": kid, "pem": pem, "expires": expires}),
            )
        )

    def list_secret_versions(self, request):
        self.lists += 1
        assert request["parent"] == f"projects/p/secrets/{KID}-public"
        return list(reversed(self.versions))  # newest first, as the API does

    def access_secret_version(self, request):
        v = next(v for v in self.versions if v.name == request["name"])
        return SimpleNamespace(payload=SimpleNamespace(data=v.payload.encode()))


@pytest.fixture
def fake(monkeypatch):
    fake = _FakeSecretManager()
    monkeypatch.setattr(secret_store, "get_secret_backend", lambda: ("gcp", fake, "p"))
    return fake


def _verify(token):
    return secret_store.decode_with_public_keys(
        KID,
        secret_store.load_public_keys(KID),
        lambda key: jwt.decode(token, key, algorithms=["RS256"], audience="opteryx"),
        (jwt.InvalidSignatureError,),
    )


def _token(priv, **claims):
    claims = {"aud": "opteryx", "sub": "x", **claims}
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": KID})


def test_two_enabled_versions_token_signed_by_the_older_verifies(fake):
    older_priv, older_pub = _keypair()
    newer_priv, newer_pub = _keypair()
    fake.add(older_pub)
    fake.add(newer_pub)

    assert secret_store.load_public_keys(KID) == [older_pub, newer_pub]
    assert _verify(_token(older_priv))["sub"] == "x"
    assert _verify(_token(newer_priv))["sub"] == "x"


def test_disabled_versions_are_not_used(fake):
    priv, pub = _keypair()
    _, other_pub = _keypair()
    fake.add(pub, state="DISABLED")
    fake.add(other_pub)

    assert secret_store.load_public_keys(KID) == [other_pub]
    with pytest.raises(jwt.InvalidSignatureError):
        _verify(_token(priv))


def test_a_version_added_after_caching_is_found(fake):
    """The cache cannot pin the wrong key: a mismatch re-reads Secret Manager."""
    first_priv, first_pub = _keypair()
    late_priv, late_pub = _keypair()
    fake.add(first_pub)
    assert _verify(_token(first_priv))["sub"] == "x"  # caches [first_pub]

    fake.add(late_pub)
    assert _verify(_token(late_priv))["sub"] == "x"
    assert secret_store.load_public_keys(KID) == [first_pub, late_pub]


def test_bad_signatures_re_read_at_most_once_per_interval(fake):
    _, pub = _keypair()
    forger_priv, _ = _keypair()
    fake.add(pub)
    secret_store.load_public_keys(KID)
    lists = fake.lists

    for _ in range(5):
        with pytest.raises(jwt.InvalidSignatureError):
            _verify(_token(forger_priv))
    assert fake.lists == lists + 1


def test_errors_other_than_the_signature_are_not_retried(fake):
    priv, pub = _keypair()
    fake.add(pub)
    expired = _token(priv, exp=1)

    with pytest.raises(jwt.ExpiredSignatureError):
        _verify(expired)


def test_a_miss_is_retried_and_a_hit_is_cached(monkeypatch):
    answers, calls = [[], ["PEM"]], []

    def lookup(kid):
        calls.append(kid)
        return answers.pop(0)

    monkeypatch.setattr(secret_store, "_load_public_keys_uncached", lookup)
    assert secret_store.load_public_keys("20261216") == []
    assert secret_store.load_public_keys("20261216") == ["PEM"]
    assert secret_store.load_public_keys("20261216") == ["PEM"]
    assert calls == ["20261216", "20261216"]


def test_the_cache_keeps_the_newest_kids(monkeypatch):
    monkeypatch.setattr(secret_store, "_load_public_keys_uncached", lambda kid: [f"PEM-{kid}"])
    for day in range(secret_store._PUBLIC_KEYS_MAX + 2):
        secret_store.load_public_keys(str(day))
    assert list(secret_store._PUBLIC_KEYS) == [
        str(d) for d in range(2, secret_store._PUBLIC_KEYS_MAX + 2)
    ]
