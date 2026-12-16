"""load_public_key caches keys it found, never a miss: a miss for a new day's kid
must not make the instance reject that day's tokens until it restarts."""

from app import secret_store


def test_a_miss_is_retried_and_a_hit_is_cached(monkeypatch):
    secret_store.load_public_key.cache_clear()
    answers, calls = [None, "PEM"], []

    def lookup(kid):
        calls.append(kid)
        return answers.pop(0)

    monkeypatch.setattr(secret_store, "_load_public_key_uncached", lookup)
    assert secret_store.load_public_key("20261216") is None
    assert secret_store.load_public_key("20261216") == "PEM"
    assert secret_store.load_public_key("20261216") == "PEM"
    assert calls == ["20261216", "20261216"]


def test_the_cache_keeps_the_newest_keys(monkeypatch):
    secret_store.load_public_key.cache_clear()
    monkeypatch.setattr(secret_store, "_load_public_key_uncached", lambda kid: f"PEM-{kid}")
    for day in range(secret_store._PUBLIC_KEYS_MAX + 2):
        secret_store.load_public_key(str(day))
    assert list(secret_store._PUBLIC_KEYS) == [str(d) for d in range(2, secret_store._PUBLIC_KEYS_MAX + 2)]
