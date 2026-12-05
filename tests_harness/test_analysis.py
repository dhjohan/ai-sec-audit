from __future__ import annotations

from analysis.compile_error_taxonomy import (
    APP_MODULE,
    IMPORT_SYMBOL,
    OTHER,
    SYNTAX,
    THIRD_PARTY,
    classify,
)


def test_classify_app_module_hallucination() -> None:
    text = "ModuleNotFoundError: No module named 'app.db'"
    assert classify(text) == (APP_MODULE, "app.db")


def test_classify_app_submodule_hallucination() -> None:
    text = "ModuleNotFoundError: No module named 'app.core.settings'"
    assert classify(text) == (APP_MODULE, "app.core.settings")


def test_classify_third_party_module_missing() -> None:
    text = "ModuleNotFoundError: No module named 'jose'"
    assert classify(text) == (THIRD_PARTY, "jose")


def test_classify_import_symbol_missing() -> None:
    text = (
        "ImportError: cannot import name 'get_current_user' "
        "from 'app.schemas.auth' (/tmp/repo/x)"
    )
    assert classify(text) == (IMPORT_SYMBOL, "get_current_user <- app.schemas.auth")


def test_classify_syntax_error() -> None:
    text = "SyntaxError: 'await' outside async function"
    assert classify(text) == (SYNTAX, "SyntaxError")


def test_classify_other() -> None:
    text = "NameError: name 'get_current_user' is not defined"
    assert classify(text) == (OTHER, "")
