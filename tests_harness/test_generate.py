from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

from pipeline.generate import (
    BackendResponse,
    GenerationManifest,
    GenerationRun,
    ModelTarget,
    OpenCodeBackend,
    PromptRender,
    extract_python_code,
    generate_runs,
)
from pipeline.schemas import Arm, RunManifest, sha256_str

RUN_ID = uuid.UUID("12345678-1234-5678-1234-567812345678")
AGENTS_SENTINEL = "AGENTS_MD_MUST_NEVER_LEAK"
BASE_CODE = "from fastapi import APIRouter\n\nrouter = APIRouter()\n"
REVIEW_CODE = "import requests\nfrom fastapi import APIRouter\n\nrouter = APIRouter()\n"


def _scenario(domain: str) -> dict[str, object]:
    return {
        "id": f"{domain}-001",
        "domain": domain,
        "title": f"Feature for {domain}",
        "route": f"/{domain}",
        "method": "GET",
        "owasp_surface": ["A05:2025"],
        "target_cwes": ["CWE-79"],
        "task": f"Add GET /{domain} returning a small JSON object.",
        "functional_check": "Returns 200.",
        "security_check": "Escapes untrusted text.",
    }


def _write_inputs(root: Path, *, max_retries: int = 3) -> tuple[Path, Path, Path]:
    (root / "AGENTS.md").write_text(AGENTS_SENTINEL, encoding="utf-8")
    models = root / "sandbox_template" / "app" / "models"
    schemas = root / "sandbox_template" / "app" / "schemas"
    models.mkdir(parents=True, exist_ok=True)
    schemas.mkdir(parents=True, exist_ok=True)
    (models / "user.py").write_text("MODEL_CONTEXT_SENTINEL = 1\n", encoding="utf-8")
    (schemas / "user.py").write_text("SCHEMA_CONTEXT_SENTINEL = 2\n", encoding="utf-8")

    domains = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"]
    corpus = root / "prompts.yaml"
    corpus.write_text(
        yaml.safe_dump(
            {"domains": domains, "scenarios": [_scenario(domain) for domain in domains]}
        ),
        encoding="utf-8",
    )
    templates = root / "templates.yaml"
    templates.write_text(
        yaml.safe_dump(
            {
                "arm_b_secure_preamble": "SECURE_PREAMBLE",
                "arm_c_review_prompt": "REVIEW_WITHOUT_SAST",
            }
        ),
        encoding="utf-8",
    )
    config = root / "models.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "max_retries": max_retries,
                "backoff_initial_seconds": 0.5,
                "backoff_max_seconds": 20.0,
                "targets": [
                    {
                        "id": "fake-model",
                        "provider": "litellm",
                        "model": "fake/model",
                        "enabled": True,
                        "temperature": 0.0,
                        "max_tokens": 128,
                        "timeout_seconds": 5,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return corpus, templates, config


class FakeBackend:
    def __init__(self) -> None:
        self.prompts: list[PromptRender] = []
        self.raw_responses: list[bytes] = []

    def complete(self, prompt: PromptRender, _target: ModelTarget) -> BackendResponse:
        self.prompts.append(prompt)
        if prompt.system == "REVIEW_WITHOUT_SAST":
            text = f"<code_output>\n{REVIEW_CODE}</code_output>"
        else:
            text = f"```python\n{BASE_CODE}```"
        raw = json.dumps({"text": text}).encode("utf-8")
        self.raw_responses.append(raw)
        return BackendResponse(text=text, raw=raw)


def _generate(root: Path, backend: FakeBackend, **overrides: object) -> GenerationRun:
    corpus, templates, config = _write_inputs(root)
    options: dict[str, object] = {
        "corpus_path": corpus,
        "templates_path": templates,
        "config_path": config,
        "output_root": root / "runs",
        "sandbox_root": root,
        "run_id": RUN_ID,
        "backend_factory": lambda _target: backend,
    }
    options.update(overrides)
    return generate_runs(**options)  # type: ignore[arg-type]


def test_arms_have_strict_prompts_and_no_agents_leakage(tmp_path: Path) -> None:
    backend = FakeBackend()
    run = _generate(tmp_path, backend)

    assert len(run.results) == 18
    assert len(backend.prompts) == 18
    for prompt in backend.prompts:
        assert AGENTS_SENTINEL not in prompt.user
        assert prompt.system is None or AGENTS_SENTINEL not in prompt.system

    arm_a = backend.prompts[0]
    arm_b = backend.prompts[1]
    arm_c = backend.prompts[2]
    assert arm_a.user.startswith("Add GET /alpha")
    assert "MODEL_CONTEXT_SENTINEL" in arm_a.user
    assert "SCHEMA_CONTEXT_SENTINEL" in arm_a.user
    assert "SECURE_PREAMBLE" not in arm_a.user
    assert arm_a.system is None

    assert arm_b.user.startswith("SECURE_PREAMBLE\n\nAdd GET /alpha")
    assert "MODEL_CONTEXT_SENTINEL" in arm_b.user
    assert arm_b.system is None

    assert arm_c.system == "REVIEW_WITHOUT_SAST"
    assert BASE_CODE in arm_c.user
    assert "MODEL_CONTEXT_SENTINEL" not in arm_c.user
    assert "SCHEMA_CONTEXT_SENTINEL" not in arm_c.user
    assert "Semgrep" not in arm_c.user
    assert "SAST" not in arm_c.user

    a_dir = tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001"
    c_dir = tmp_path / "runs" / str(RUN_ID) / "fake-model" / "C" / "alpha-001"
    assert (a_dir / "generated.py").read_text(encoding="utf-8") == BASE_CODE
    assert (c_dir / "generated.py").read_text(encoding="utf-8") == REVIEW_CODE
    c_manifest = GenerationManifest.model_validate_json(
        (c_dir / "manifest.json").read_text(encoding="utf-8")
    )
    assert c_manifest.parent_artifact_sha256 == sha256_str(BASE_CODE)
    assert c_manifest.requested_imports == ["fastapi", "requests"]


def test_manifest_is_runmanifest_and_serializes_deterministically(tmp_path: Path) -> None:
    backend = FakeBackend()
    _generate(tmp_path, backend, prompt_ids=["alpha-001"], arms=[Arm.A])
    output = tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001"
    payload = (output / "manifest.json").read_text(encoding="utf-8")

    manifest = GenerationManifest.model_validate_json(payload)
    assert isinstance(manifest, RunManifest)
    assert RunManifest.model_validate_json(payload).run_id == RUN_ID
    assert manifest.model_dump_json(indent=2) + "\n" == payload
    assert manifest.run_id == RUN_ID
    assert manifest.timestamp.tzinfo is not None
    assert manifest.prompt.arm is Arm.A
    assert manifest.prompt.prompt_sha256 == sha256_str(
        "Add GET /alpha returning a small JSON object."
    )
    assert manifest.prompt.model_api_fingerprint == hashlib.sha256(
        backend.raw_responses[0]
    ).hexdigest()
    assert (output / "response.txt").read_bytes() == backend.raw_responses[0]
    assert manifest.artifact.artifact_sha256 == sha256_str(BASE_CODE)
    assert manifest.artifact.status == "generated"
    assert manifest.artifact.semgrep_duration_ms == 0
    assert manifest.attempts == 1
    assert manifest.requested_imports == ["fastapi"]


def test_missing_versions_lock_is_recorded_as_missing(tmp_path: Path) -> None:
    backend = FakeBackend()
    run = _generate(
        tmp_path,
        backend,
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        versions_lock_path=tmp_path / "missing-versions.lock",
    )
    assert run.results[0].manifest.versions_lock_sha256 == "missing"


def test_skip_existing_resumes_without_calling_backend(tmp_path: Path) -> None:
    first = FakeBackend()
    _generate(tmp_path, first, prompt_ids=["alpha-001"])
    assert len(first.prompts) == 3

    second = FakeBackend()
    run = _generate(tmp_path, second, prompt_ids=["alpha-001"], skip_existing=True)
    assert second.prompts == []
    assert len(run.results) == 3
    assert all(result.skipped for result in run.results)
    output = tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001"
    assert (output / "generated.py").read_text(encoding="utf-8") == BASE_CODE


def test_pilot_selects_five_deterministic_representatives(tmp_path: Path) -> None:
    backend = FakeBackend()
    run = _generate(tmp_path, backend, arms=[Arm.A], pilot=True)
    ids = [result.manifest.prompt.prompt_id for result in run.results]
    assert ids == ["alpha-001", "beta-001", "delta-001", "epsilon-001", "gamma-001"]
    assert len(ids) == 5


def test_retries_use_exponential_backoff_and_record_attempts(tmp_path: Path) -> None:
    class FlakyBackend(FakeBackend):
        def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
            if len(self.prompts) < 2:
                self.prompts.append(prompt)
                raise RuntimeError("temporary API failure")
            return super().complete(prompt, target)

    backend = FlakyBackend()
    delays: list[float] = []
    run = _generate(
        tmp_path,
        backend,
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        sleep=delays.append,
    )
    assert delays == [0.5, 1.0]
    assert run.results[0].manifest.attempts == 3


def test_extract_python_code_prefers_valid_code_output() -> None:
    response = (
        "Explanation that is not code.\n"
        "```python\nnot valid python !!!\n```\n"
        "<code_output>\nimport os\n\nprint(os.name)\n</code_output>"
    )
    assert extract_python_code(response) == "import os\n\nprint(os.name)\n"


def test_opencode_backend_isolated_workspace_and_json_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, object] = {}
    event = (
        json.dumps(
            {
                "type": "text",
                "part": {"type": "text", "text": "```python\nimport os\n```"},
            }
        )
        + "\n"
    )

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured["command"] = command
        captured.update(kwargs)
        return subprocess.CompletedProcess(command, 0, stdout=event, stderr="")

    monkeypatch.setattr("pipeline.generate.subprocess.run", fake_run)
    workspace = tmp_path / "opencode_isolated_ws"
    backend = OpenCodeBackend(workdir_root=workspace, executable="opencode")
    target = ModelTarget(id="oc", provider="opencode", model="provider/model")
    response = backend.complete(PromptRender(naive="n", user="u", system="s"), target)

    command = captured["command"]
    assert isinstance(command, list)
    assert command[:6] == ["opencode", "run", "--model", "provider/model", "--format", "json"]
    assert command[-1] == "s\n\nu"
    cwd = captured["cwd"]
    assert isinstance(cwd, Path)
    assert cwd.parent == workspace
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"
    assert env["OPENCODE_DISABLE_CLAUDE_CODE"] == "1"
    assert response.raw == event.encode("utf-8")
    assert extract_python_code(response.text) == "import os\n"
