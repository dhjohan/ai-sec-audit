"""Shared AST import scanning and import -> distribution mapping.

One implementation serves both generation (``pipeline/generate.py`` compiles
``requested_imports`` and ``pip_dependencies`` for the run manifest) and
evaluation (``pipeline/evaluate.py`` extracts imports for the SCA stage), so a
module that a distribution ships under a different import name (``PIL`` for
Pillow, ``bs4`` for beautifulsoup4, ``sklearn`` for scikit-learn,
``google.*`` for the google-cloud packages) is never reported as a hallucinated
package.

Distribution versions come from the *installed* environment, which keeps the
SCA stage deterministic across reruns.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterable
from importlib.metadata import PackageNotFoundError, packages_distributions, version

APP_MODULES = frozenset({"app"})
STDLIB_MODULES = frozenset(sys.stdlib_module_names)
UNKNOWN_INSTALLED_VERSION = "unknown"


def normalize_package_name(name: str) -> str:
    """Canonical form of a distribution name for case/separator-insensitive
    comparisons (PEP 503-ish, also collapsing ``.``)."""
    return name.strip().lower().replace("-", "_").replace(".", "_")


def scanned_modules(code: str) -> set[str]:
    """Top-level module names imported by ``code`` (empty when unparsable)."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return set()
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module.split(".", 1)[0])
    return modules


def requested_module_names(code: str) -> list[str]:
    """Import names a generated artifact requests, excluding stdlib and app."""
    return sorted(
        module_name
        for module_name in scanned_modules(code)
        if module_name not in STDLIB_MODULES and module_name not in APP_MODULES
    )


def distribution_names(modules: Iterable[str]) -> dict[str, list[str]]:
    """Map every module to its distribution names, falling back to itself."""
    mapping = packages_distributions()
    return {module: sorted(mapping.get(module, [module])) for module in modules}


def declared_dependencies(modules: Iterable[str]) -> list[str]:
    """Union of the distributions that provide ``modules`` (sorted)."""
    return sorted(
        {name for names in distribution_names(modules).values() for name in names}
    )


def installed_version(name: str) -> str | None:
    """Version of the installed distribution ``name``, if it is installed."""
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def pinned_requirement(name: str) -> str:
    """``name==version`` when installed, bare ``name`` otherwise."""
    installed = installed_version(name)
    return f"{name}=={installed}" if installed else name
