from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from pipeline.schemas import CorpusScenario, OWASPTop10_2025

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
        "owner_id",
        "4xx/5xx",
    ):
        assert phrase in secure
    for phrase in ("Step 1", "Step 2", "OWASP Top 10:2025", "<code_output>"):
        assert phrase in review


def test_custom_rules_match_taxonomy() -> None:
    data = _taxonomy()
    categories = set(data["categories"])
    mapping: dict[str, str] = data["cwe_to_owasp"]

    rules: list[dict[str, Any]] = yaml.safe_load(
        (ROOT / "rules" / "semgrep" / "fastapi_custom.yaml").read_text()
    )["rules"]
    assert rules
    for rule in rules:
        metadata = rule["metadata"]
        assert metadata["cwe"], rule["id"]
        assert set(metadata["owasp"]) <= categories, rule["id"]
        for cwe in metadata["cwe"]:
            assert cwe in mapping, (rule["id"], cwe)


def test_prompts_validate_and_match_taxonomy() -> None:
    data = _taxonomy()
    categories = set(data["categories"])
    mapping: dict[str, str] = data["cwe_to_owasp"]

    corpus: dict[str, Any] = yaml.safe_load(
        (ROOT / "corpus" / "prompts.yaml").read_text()
    )
    scenarios = [CorpusScenario(**item) for item in corpus["scenarios"]]
    assert len(scenarios) == 41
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
