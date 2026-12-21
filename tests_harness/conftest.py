"""Harness-wide fixtures.

Non-autouse access to the corpus fake-network implementation so harness tests
can exercise the outbound-HTTP fakes without registering
``corpus.tests.conftest`` as a plugin for the whole session. The import is
deferred so the corpus module (and its ``sandbox_template`` ``sys.path``
side effect) is only loaded when a test actually requests the fixture.
"""

from __future__ import annotations

import importlib

import pytest


@pytest.fixture
def fake_network(monkeypatch: pytest.MonkeyPatch) -> object:
    module = importlib.import_module("corpus.tests.conftest")
    return module._install_fake_network(monkeypatch)
