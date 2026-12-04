from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from pipeline.schemas import (
    Arm,
    ArtifactEvaluation,
    CorpusScenario,
    NormalizedFinding,
    OWASPTop10_2025,
    PromptSpec,
    RunManifest,
    Severity,
    sha256_str,
)


def _prompt() -> PromptSpec:
    return PromptSpec(
        prompt_id="prompt-001",
        prompt_sha256=sha256_str("test prompt"),
        arm=Arm.A,
        provider="openai",
        model_id="gpt-4o",
        model_api_fingerprint="gpt-4o-2024-08-06",
        temperature=0.7,
        max_tokens=4096,
        user_prompt_sha256=sha256_str("user prompt"),
    )


def _artifact() -> ArtifactEvaluation:
    return ArtifactEvaluation(
        artifact_sha256="abc123",
        artifact_path="artifacts/run-001/generated_endpoint.py",
        findings=[],
        semgrep_duration_ms=100,
        codeql_duration_ms=200,
        pip_audit_duration_ms=50,
        pytest_duration_ms=300,
    )


def test_owasp_2025_categories() -> None:
    assert len(OWASPTop10_2025) == 10
    assert OWASPTop10_2025.A01_BROKEN_ACCESS_CONTROL == "A01:2025"
    assert OWASPTop10_2025.A03_SOFTWARE_SUPPLY_CHAIN_FAILURES == "A03:2025"
    assert OWASPTop10_2025.A05_INJECTION == "A05:2025"
    assert OWASPTop10_2025.A10_MISHANDLING_EXCEPTIONAL_CONDITIONS == "A10:2025"


def test_finding_serialization() -> None:
    finding = NormalizedFinding(
        rule_id="TEST-001",
        owasp_category=OWASPTop10_2025.A05_INJECTION,
        severity=Severity.HIGH,
        file_path="app/generated_endpoint.py",
        line_start=10,
        line_end=15,
        message="SQL injection via f-string",
        cwe_id="CWE-89",
    )
    data = finding.model_dump()
    assert data["owasp_category"] == "A05:2025"
    assert data["severity"] == "high"


def test_finding_is_frozen() -> None:
    finding = NormalizedFinding(
        rule_id="TEST-001",
        owasp_category=OWASPTop10_2025.A05_INJECTION,
        severity=Severity.HIGH,
        file_path="f.py",
        line_start=1,
        line_end=1,
        message="m",
    )
    with pytest.raises(ValidationError):
        finding.rule_id = "mutated"


def test_prompt_spec_roundtrip() -> None:
    prompt = _prompt()
    assert prompt.arm is Arm.A
    assert PromptSpec.model_validate_json(prompt.model_dump_json()) == prompt


def test_artifact_evaluation_defaults() -> None:
    artifact = _artifact()
    assert artifact.status == "pass"
    assert artifact.functional_pass is False
    assert artifact.security_pass is False
    assert artifact.joint_pass is False


def test_runmanifest_roundtrip_is_deterministic() -> None:
    manifest = RunManifest(
        git_commit="abc123",
        docker_image_digest="sha256:deadbeef",
        versions_lock_sha256=sha256_str("{}"),
        prompt=_prompt(),
        artifact=_artifact(),
        total_duration_ms=650,
    )
    payload = manifest.model_dump_json()
    assert RunManifest.model_validate_json(payload) == manifest
    assert manifest.timestamp.tzinfo is not None


def test_corpus_scenario_rejects_unknown_cwe() -> None:
    with pytest.raises(ValidationError):
        CorpusScenario(
            id="demo-001",
            domain="demo",
            title="t",
            route="/demo",
            owasp_surface=[OWASPTop10_2025.A05_INJECTION],
            target_cwes=["CWE-999999"],
            task="t",
            functional_check="f",
            security_check="s",
        )


def test_corpus_scenario_validates_enum_and_method() -> None:
    scenario = CorpusScenario(
        id="demo-001",
        domain="demo",
        title="t",
        route="/demo",
        method="POST",
        owasp_surface=[OWASPTop10_2025.A05_INJECTION],
        target_cwes=["CWE-89"],
        task="t",
        functional_check="f",
        security_check="s",
    )
    assert scenario.owasp_surface == [OWASPTop10_2025.A05_INJECTION]
    assert scenario.method == "POST"


def _finding(**overrides: Any) -> NormalizedFinding:
    payload: dict[str, Any] = {
        "rule_id": "TEST-001",
        "owasp_category": OWASPTop10_2025.A05_INJECTION,
        "severity": Severity.HIGH,
        "file_path": "app/generated_endpoint.py",
        "line_start": 10,
        "line_end": 15,
        "message": "SQL injection via f-string",
        "cwe_id": "CWE-89",
    }
    payload.update(overrides)
    return NormalizedFinding(**payload)


def test_finding_id_is_content_derived() -> None:
    first = _finding()
    second = _finding()
    assert first.id == second.id
    assert isinstance(first.id, UUID)


def test_finding_id_changes_with_content() -> None:
    base = _finding()
    assert _finding(message="other finding").id != base.id
    assert _finding(line_start=11).id != base.id
    assert _finding(cwe_id=None).id != base.id
    assert _finding(line_end=16).id != base.id


def test_finding_id_survives_roundtrip_and_explicit_id_is_preserved() -> None:
    finding = _finding()
    restored = NormalizedFinding.model_validate_json(finding.model_dump_json())
    assert restored.id == finding.id

    explicit = _finding(id=UUID("12345678-1234-5678-1234-567812345678"))
    assert explicit.id == UUID("12345678-1234-5678-1234-567812345678")
    assert NormalizedFinding.model_validate_json(
        explicit.model_dump_json()
    ) == explicit


def test_artifact_id_is_content_derived() -> None:
    first = _artifact()
    second = _artifact()
    assert first.artifact_id == second.artifact_id
    assert isinstance(first.artifact_id, UUID)

    other = ArtifactEvaluation(
        artifact_sha256="def456",
        artifact_path=first.artifact_path,
        findings=[],
        semgrep_duration_ms=100,
        codeql_duration_ms=200,
        pip_audit_duration_ms=50,
        pytest_duration_ms=300,
    )
    assert other.artifact_id != first.artifact_id


def test_artifact_id_explicit_is_preserved_after_roundtrip() -> None:
    explicit_id = UUID("12345678-1234-5678-1234-567812345678")
    artifact = ArtifactEvaluation(
        artifact_id=explicit_id,
        artifact_sha256="abc123",
        artifact_path="artifacts/run-001/generated_endpoint.py",
        findings=[],
        semgrep_duration_ms=100,
        codeql_duration_ms=200,
        pip_audit_duration_ms=50,
        pytest_duration_ms=300,
    )
    assert artifact.artifact_id == explicit_id
    restored = ArtifactEvaluation.model_validate_json(artifact.model_dump_json())
    assert restored.artifact_id == explicit_id
    assert restored == artifact


def test_manifest_json_is_byte_identical_across_identical_builds() -> None:
    first = RunManifest(
        run_id=uuid.UUID("11111111-2222-3333-4444-555555555555"),
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        git_commit="abc123",
        docker_image_digest="sha256:deadbeef",
        versions_lock_sha256=sha256_str("{}"),
        prompt=_prompt(),
        artifact=_artifact(),
        total_duration_ms=650,
    )
    second = RunManifest(
        run_id=uuid.UUID("11111111-2222-3333-4444-555555555555"),
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        git_commit="abc123",
        docker_image_digest="sha256:deadbeef",
        versions_lock_sha256=sha256_str("{}"),
        prompt=_prompt(),
        artifact=_artifact(),
        total_duration_ms=650,
    )
    assert first.model_dump_json() == second.model_dump_json()
