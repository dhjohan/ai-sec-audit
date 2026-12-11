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


def test_removed_item_is_tolerated() -> None:
    kept = _Item("test_a", object())
    removed = _Item("test_b", object())
    _assert_items_unchanged(_snapshot([kept, removed]), [kept])


def test_framework_wrapper_is_tolerated() -> None:
    def original() -> None:
        pass

    @functools.wraps(original)
    def wrapper() -> None:
        pass

    _assert_items_unchanged([("test_a", original)], [_Item("test_a", wrapper)])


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
