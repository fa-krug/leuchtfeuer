"""Write-only secrets: stored encrypted, kept when omitted, and in lists only with their item and only while it
points where they were given for."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from app.services import settings_store
from tests.conftest import db_session

PW = "pw-" + "x" * 16  # obviously fake
AREA = "test_credentials"


@pytest.fixture
def list_area(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A settings area with a list of items that carry secrets."""
    monkeypatch.setitem(settings_store.DEFAULTS, AREA, {"items": []})
    monkeypatch.setitem(settings_store.SECRET_FIELDS, AREA, ["items.*.secret"])
    yield


def _items() -> list[dict[str, object]]:
    db = db_session()
    try:
        return list(settings_store.get_internal(db, AREA)["items"])
    finally:
        db.close()


def _update(items: list[dict[str, object]]) -> dict[str, object]:
    db = db_session()
    try:
        out = settings_store.update(db, AREA, {"items": items})
        db.commit()
        return out
    finally:
        db.close()


def test_a_secret_never_goes_to_a_changed_host(list_area: None) -> None:
    _update([{"host": "registry.acme.test", "username": "bot", "secret": PW}])
    out = _update([{"host": "evil.test", "username": "bot", "secret": {"set": True}}])
    assert _items() == [{"host": "evil.test", "username": "bot", "secret": None}]
    assert out["items"][0]["secret"] == {"set": False}  # type: ignore[index]


def test_a_kept_secret_stays_with_its_item(list_area: None) -> None:
    out = _update([{"host": "a.test", "username": "u", "secret": "pa-fake"}, {"host": "b.test", "secret": "pb-fake"}])
    items = out["items"]
    assert items[1]["secret"] == {"set": True}  # type: ignore[index]
    _update([items[1], {"host": "c.test", "username": "u"}])  # type: ignore[index]
    assert [(r["host"], r.get("secret")) for r in _items()] == [("b.test", "pb-fake"), ("c.test", None)]
    # a new user name on the same host keeps it
    _update([{"host": "b.test", "username": "bot2", "secret": {"set": True}}])
    assert _items()[0]["secret"] == "pb-fake"


def test_an_item_matched_by_id_keeps_its_secret_only_on_the_same_host_and_auth(list_area: None) -> None:
    db = db_session()
    try:
        item = {"id": "r1", "host": "npm.acme.test", "auth": "bearer", "username": "", "secret": PW}
        settings_store.update(db, AREA, {"items": [item]})
        kept = {**item, "host": "NPM.acme.test", "secret": None}  # host case does not matter
        settings_store.update(db, AREA, {"items": [kept]})
        assert settings_store.get_internal(db, AREA)["items"][0]["secret"] == PW
        for change in ({"host": "evil.test"}, {"auth": "basic"}):
            settings_store.update(db, AREA, {"items": [item]})
            settings_store.update(db, AREA, {"items": [{**item, **change, "secret": {"set": True}}]})
            assert settings_store.get_internal(db, AREA)["items"][0]["secret"] is None, change
    finally:
        db.rollback()
        db.close()
