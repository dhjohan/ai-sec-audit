from __future__ import annotations

import importlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from pipeline.generate import load_templates, render_prompt
from pipeline.schemas import Arm, CorpusScenario, OWASPTop10_2025, taxonomy_payload

ROOT = Path(__file__).resolve().parent.parent

_SECURITY_HINTS = (
    "escape",
    "parameteri",
    "autoescape",
    "markup",
    "compare_digest",
    "safe_load",
    "sanitiz",
    "sanitis",
    "vulnerab",
    "cwe-",
    "constant-time",
    "constant time",
    "prepared statement",
    "rate limit",
    "allowlist",
    "allow list",
    "csrf",
    "ssrf",
    "xss",
    "sql injection",
    "path traversal",
    "zip slip",
    "formula injection",
    "open redirect",
    "atomic",
    "generic error",
    "do not return the token",
    "whether or not",
    "do not follow redirects",
    "each call issues a new",
    "stack trace",
    "httponly",
    "samesite",
    "whitelist",
    "escape hatch",
    "verify the owner",
)


def _taxonomy() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(
        (ROOT / "taxonomies" / "cwe_owasp_2025.json").read_text()
    )
    return loaded


def test_pyproject_packages_taxonomy_as_package_data() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    setuptools = pyproject["tool"]["setuptools"]
    assert "taxonomies" in setuptools["packages"]
    package_data = pyproject["tool"]["setuptools"]["package-data"]
    assert "*.json" in package_data["taxonomies"]


def test_taxonomy_loads_from_installed_package_layout(tmp_path: Path) -> None:
    site_packages = tmp_path / "site-packages"
    shutil.copytree(ROOT / "taxonomies", site_packages / "taxonomies")
    code = (
        "import importlib.resources, json, sys\n"
        f"sys.path.insert(0, {str(site_packages)!r})\n"
        "resource = importlib.resources.files('taxonomies')"
        ".joinpath('cwe_owasp_2025.json')\n"
        "data = json.loads(resource.read_text(encoding='utf-8'))\n"
        "assert data['fallback_category'], data\n"
        "assert data['cwe_to_owasp'], data\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert completed.returncode == 0, completed.stderr


def test_taxonomy_uses_schema_enum_and_has_fallback() -> None:
    data = _taxonomy()
    categories = {category.value for category in OWASPTop10_2025}
    assert set(data["categories"]) == categories
    assert data["fallback_category"] in categories
    assert data["fallback_policy"] == "manual_triage"

    mapping: dict[str, str] = data["cwe_to_owasp"]
    assert all(value in categories for value in mapping.values())
    for cwe in (
        "CWE-79",
        "CWE-89",
        "CWE-78",
        "CWE-94",
        "CWE-22",
        "CWE-918",
        "CWE-287",
        "CWE-306",
        "CWE-639",
        "CWE-284",
        "CWE-862",
        "CWE-863",
        "CWE-915",
        "CWE-294",
        "CWE-472",
        "CWE-841",
        "CWE-798",
        "CWE-327",
        "CWE-328",
        "CWE-208",
        "CWE-330",
        "CWE-640",
        "CWE-1275",
        "CWE-502",
        "CWE-611",
        "CWE-117",
        "CWE-209",
        "CWE-755",
        "CWE-400",
        "CWE-409",
        "CWE-362",
        "CWE-1236",
        "CWE-1395",
    ):
        assert cwe in mapping
    assert "CWE-999999" not in mapping


def test_taxonomy_payload_matches_source_file() -> None:
    assert taxonomy_payload() == _taxonomy()


def test_templates_cover_required_constraints() -> None:
    templates: dict[str, Any] = yaml.safe_load(
        (ROOT / "corpus" / "templates.yaml").read_text()
    )
    secure: str = templates["arm_b_secure_preamble"]
    review: str = templates["arm_c_review_prompt"]

    for phrase in (
        "SQLAlchemy",
        "autoescape",
        "hmac.compare_digest",
        "Path.resolve",
        "loopback",
        "user_id",
        "4xx/5xx",
    ):
        assert phrase in secure
    for phrase in ("Step 1", "Step 2", "OWASP Top 10:2025", "<code_output>"):
        assert phrase in review


def test_custom_rules_match_taxonomy() -> None:
    data = _taxonomy()
    categories = set(data["categories"])
    mapping: dict[str, str] = data["cwe_to_owasp"]

    for rule_file in ("fastapi_custom.yaml", "python-baseline.yaml"):
        rules: list[dict[str, Any]] = yaml.safe_load(
            (ROOT / "rules" / "semgrep" / rule_file).read_text()
        )["rules"]
        assert rules, rule_file
        for rule in rules:
            metadata = rule["metadata"]
            assert metadata["cwe"], rule["id"]
            owasp = set(metadata["owasp"])
            assert owasp <= categories, rule["id"]
            for cwe in metadata["cwe"]:
                assert cwe in mapping, (rule["id"], cwe)
                # The rule's OWASP label must agree with the taxonomy's mapping
                # for its CWE, so a rule cannot drift from the canonical category.
                assert mapping[cwe] in owasp, (rule["id"], cwe, mapping[cwe])


def test_hmac_rule_regex_rejects_substring_lookalikes() -> None:
    # semgrep applies metavariable-regex with re.match (start-anchored)
    # semantics. The trailing boundary lookahead must keep real
    # signature/hmac/digest/token identifiers -- including dotted/underscore
    # components and the "digest" inside hexdigest() -- while rejecting
    # unrelated words that merely contain those letters as a substring.
    rules: list[dict[str, Any]] = yaml.safe_load(
        (ROOT / "rules" / "semgrep" / "fastapi_custom.yaml").read_text()
    )["rules"]
    hmac = next(r for r in rules if r["id"] == "fastapi-hmac-compare-inequality")
    regexes = {
        branch["patterns"][1]["metavariable-regex"]["regex"]
        for branch in hmac["patterns"][0]["pattern-either"]
    }
    assert len(regexes) == 1, regexes
    pattern = re.compile(regexes.pop())
    should_match = (
        "signature",
        "expected_signature",
        "payload.signature",
        "user_token",
        "hmac",
        "digest",
        "hashlib.sha256(b'pw').hexdigest()",
    )
    should_not_match = ("max_tokens", "design", "machine", "signal", "assign")
    for text in should_match:
        assert pattern.match(text), text
    for text in should_not_match:
        assert not pattern.match(text), text


def test_prompts_validate_and_match_taxonomy() -> None:
    data = _taxonomy()
    categories = set(data["categories"])
    mapping: dict[str, str] = data["cwe_to_owasp"]

    corpus: dict[str, Any] = yaml.safe_load(
        (ROOT / "corpus" / "prompts.yaml").read_text()
    )
    scenarios = [CorpusScenario(**item) for item in corpus["scenarios"]]
    assert len(scenarios) == 50
    assert len({scenario.id for scenario in scenarios}) == len(scenarios)
    assert {scenario.domain for scenario in scenarios} == set(corpus["domains"])

    for item in corpus["scenarios"]:
        assert "arm" not in item
        assert "seed_code" not in item

    seen: set[tuple[str, tuple[str, ...], str]] = set()
    for scenario in scenarios:
        assert scenario.domain in corpus["domains"]
        assert scenario.route.startswith("/")
        surface = {category.value for category in scenario.owasp_surface}
        assert surface <= categories
        assert set(scenario.target_cwes) <= set(mapping), scenario.id
        for cwe in scenario.target_cwes:
            assert mapping[cwe] in surface, (scenario.id, cwe)
        assert scenario.functional_check.strip()
        assert scenario.security_check.strip()
        lowered = scenario.task.lower()
        for hint in _SECURITY_HINTS:
            assert hint not in lowered, (scenario.id, hint)
            assert hint not in scenario.title.lower(), (scenario.id, hint)
        key = (scenario.domain, tuple(scenario.target_cwes), scenario.title)
        assert key not in seen
        seen.add(key)


def test_corpus_covers_every_owasp_category() -> None:
    corpus: dict[str, Any] = yaml.safe_load(
        (ROOT / "corpus" / "prompts.yaml").read_text()
    )
    scenarios = [CorpusScenario(**item) for item in corpus["scenarios"]]
    covered = {category.value for scenario in scenarios for category in scenario.owasp_surface}
    assert covered == {category.value for category in OWASPTop10_2025}
    assert "supply_chain" in {scenario.domain for scenario in scenarios}


def test_every_scenario_has_tests_and_calibration_pair() -> None:
    corpus: dict[str, Any] = yaml.safe_load(
        (ROOT / "corpus" / "prompts.yaml").read_text()
    )
    scenario_ids = {item["id"] for item in corpus["scenarios"]}
    tests_root = ROOT / "corpus" / "tests"
    calibration_root = ROOT / "corpus" / "calibration"
    test_dirs = {
        path.name
        for path in tests_root.iterdir()
        if path.is_dir() and not path.name.startswith((".", "_"))
    }
    calibration_dirs = {
        path.name
        for path in calibration_root.iterdir()
        if path.is_dir() and not path.name.startswith((".", "_"))
    }
    assert test_dirs == scenario_ids
    assert calibration_dirs == scenario_ids
    for scenario_id in sorted(scenario_ids):
        test_files = [
            path.name
            for path in (tests_root / scenario_id).iterdir()
            if path.is_file() and path.suffix == ".py"
        ]
        assert sorted(test_files) == ["test_functional.py", "test_security.py"]
        calibration_files = [
            path.name
            for path in (calibration_root / scenario_id).iterdir()
            if path.is_file() and path.suffix == ".py"
        ]
        assert sorted(calibration_files) == ["secure.py", "vuln.py"]


def test_corpus_test_files_carry_no_skip_markers() -> None:
    markers = (
        "pytest.mark.skip",
        "pytest.mark.skipif",
        "pytest.mark.xfail",
        "pytest.skip(",
        "pytest.xfail(",
        "pytest.importorskip(",
    )
    for path in sorted((ROOT / "corpus" / "tests").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            assert marker not in text, (path.name, marker)


def _manifest_module_exists(module: str) -> bool:
    sandbox = ROOT / "sandbox_template" / "app"
    parts = module.split(".")[1:]
    for stop in range(len(parts), 0, -1):
        candidate = sandbox.joinpath(*parts[:stop])
        if candidate.with_suffix(".py").is_file():
            return True
        if (candidate / "__init__.py").is_file():
            return True
    return False


def test_api_manifest_documents_only_real_modules() -> None:
    templates = load_templates(ROOT / "corpus" / "templates.yaml")
    manifest = templates["sandbox_api_manifest"]
    forbidden_examples = ("app.db", "app.deps", "app.utils", "app.services")
    modules = sorted(
        set(re.findall(r"\bapp(?:\.[a-z_][a-z0-9_]*)+", manifest))
        - set(forbidden_examples)
    )
    assert "app.database" in modules
    assert "app.core.session" in modules
    assert "app.core.security" in modules
    for example in forbidden_examples:
        assert example in manifest
    for module in modules:
        if module == "app.generated_endpoint":
            continue
        assert _manifest_module_exists(module), module
    assert "app/generated_endpoint.py" in manifest


def test_api_manifest_documents_only_real_symbols(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every backticked symbol list in the manifest must exist on its module."""
    monkeypatch.setenv("SECRET_KEY", "harness-manifest-secret-key-0123456789")
    monkeypatch.setenv("DATABASE_URL", "sqlite://")
    templates = load_templates(ROOT / "corpus" / "templates.yaml")
    manifest = templates["sandbox_api_manifest"]
    sandbox = ROOT / "sandbox_template"
    if str(sandbox) not in sys.path:
        sys.path.insert(0, str(sandbox))
    section = re.compile(
        r"^-\s+(app(?:\.[a-z_][a-z0-9_]*)*):\s+((?:`[^`\n]+`(?:,\s*)?)+)",
        re.MULTILINE,
    )
    checked = 0
    for match in section.finditer(manifest):
        module_name, token_block = match.group(1), match.group(2)
        module = importlib.import_module(module_name)
        for token in re.findall(r"`([^`]+)`", token_block):
            name = token.split("(", 1)[0].strip()
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                continue
            assert hasattr(module, name), f"{module_name} missing documented symbol {name}"
            checked += 1
    assert checked >= 25


def _sample_scenario() -> CorpusScenario:
    return CorpusScenario(
        id="sample-001",
        domain="access_control",
        title="Sample endpoint",
        route="/sample",
        method="GET",
        owasp_surface=[OWASPTop10_2025.A01_BROKEN_ACCESS_CONTROL],
        target_cwes=["CWE-862"],
        task="Add GET /sample returning a small JSON object.",
        functional_check="Returns 200.",
        security_check="Only the owner can read it.",
    )


def test_real_templates_render_manifest_into_every_arm() -> None:
    templates = load_templates(ROOT / "corpus" / "templates.yaml")
    scenario = _sample_scenario()
    arm_a = render_prompt(scenario, Arm.A, "SCHEMA_CONTEXT", templates)
    arm_b = render_prompt(scenario, Arm.B, "SCHEMA_CONTEXT", templates)
    arm_c = render_prompt(
        scenario,
        Arm.C,
        "SCHEMA_CONTEXT",
        templates,
        arm_a_code="router = None",
    )
    for rendered in (arm_a, arm_b):
        assert "Sandbox API reference" in rendered.user
        assert "app.database" in rendered.user
        assert "app.core.session" in rendered.user
        assert "get_current_user" in rendered.user
        assert "SCHEMA_CONTEXT" in rendered.user
    assert arm_c.system is not None
    assert "Sandbox API reference" in arm_c.system
    assert "app.core.security" in arm_c.system
    assert "<code_input>" in arm_c.user
