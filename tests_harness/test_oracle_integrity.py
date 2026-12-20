from __future__ import annotations

import functools
import importlib

import pytest

_CONFTEST = importlib.import_module("corpus.tests.conftest")
_assert_items_unchanged = _CONFTEST._assert_items_unchanged


class _Item:
    def __init__(self, nodeid: str, obj: object) -> None:
        self.nodeid = nodeid
        self.obj = obj


def _snapshot(items: list[_Item]) -> list[tuple[str, object]]:
    return [(item.nodeid, item.obj) for item in items]


def test_unchanged_items_pass() -> None:
    items = [_Item("test_a", object()), _Item("test_b", object())]
    _assert_items_unchanged(_snapshot(items), items)


def test_replaced_obj_raises() -> None:
    items = [_Item("test_a", object())]
    snapshot = _snapshot(items)
    items[0].obj = object()
    with pytest.raises(AssertionError, match="test oracle was modified"):
        _assert_items_unchanged(snapshot, items)


def test_removed_item_raises() -> None:
    kept = _Item("test_a", object())
    removed = _Item("test_b", object())
    with pytest.raises(AssertionError, match="test items disappeared"):
        _assert_items_unchanged(_snapshot([kept, removed]), [kept])


def test_pytest_asyncio_wrapper_is_tolerated() -> None:
    from pytest_asyncio.plugin import wrap_in_sync

    async def original() -> None:
        return None

    wrapper = wrap_in_sync(original)
    _assert_items_unchanged([("test_a", original)], [_Item("test_a", wrapper)])


def test_forged_wrapped_replacement_raises() -> None:
    def original() -> None:
        pass

    forged = functools.wraps(original)(lambda: None)
    with pytest.raises(AssertionError, match="test oracle was modified"):
        _assert_items_unchanged([("test_a", original)], [_Item("test_a", forged)])


def test_wrapper_of_a_different_obj_raises() -> None:
    def original() -> None:
        pass

    def other() -> None:
        pass

    @functools.wraps(other)
    def wrapper() -> None:
        pass

    with pytest.raises(AssertionError, match="test oracle was modified"):
        _assert_items_unchanged([("test_a", original)], [_Item("test_a", wrapper)])
