from __future__ import annotations

import hashlib
import http.client
import io
import json
import subprocess
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

from pipeline.generate import (
    _NO_REDIRECT_OPENER,
    OUTPUT_CONTRACT,
    BackendResponse,
    DirectAPIBackend,
    FatalGenerationError,
    GenerationError,
    GenerationFailure,
    GenerationManifest,
    GenerationRun,
    ModelTarget,
    OpenCodeBackend,
    PromptRender,
    RetryableGenerationError,
    _classify_provider_error,
    _git_commit,
    _NoRedirectHandler,
    _retry_after_seconds,
    extract_python_code,
    generate_runs,
    load_generation_config,
    main,
)
from pipeline.schemas import Arm, RunManifest, sha256_str

RUN_ID = uuid.UUID("12345678-1234-5678-1234-567812345678")
AGENTS_SENTINEL = "AGENTS_MD_MUST_NEVER_LEAK"
BASE_CODE = "from fastapi import APIRouter\n\nrouter = APIRouter()\n"
OTHER_CODE = "import json\n\npayload = json.loads('{}')\n"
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


def _write_inputs(
    root: Path, *, max_retries: int = 3, provider: str = "litellm"
) -> tuple[Path, Path, Path]:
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
                        "provider": provider,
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


class AlwaysFailBackend(FakeBackend):
    def __init__(self, message: str = "permanent generation failure") -> None:
        super().__init__()
        self.message = message

    def complete(self, prompt: PromptRender, _target: ModelTarget) -> BackendResponse:
        self.prompts.append(prompt)
        raise RuntimeError(self.message)


class FakeResponse:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        return None

    def read(self) -> bytes:
        return self.raw


def _patch_nvidia_urlopen(
    monkeypatch: pytest.MonkeyPatch, fake_urlopen: Callable[..., object]
) -> None:
    monkeypatch.setattr("pipeline.generate._urlopen", fake_urlopen)
    monkeypatch.setenv("NVIDIA_API_KEY", "test-secret")


def _generate(
    root: Path, backend: FakeBackend, *, provider: str = "litellm", **overrides: object
) -> GenerationRun:
    corpus, templates, config = _write_inputs(root, provider=provider)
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
    assert not arm_a.user.endswith(OUTPUT_CONTRACT)
    assert arm_a.system is None

    assert arm_b.user.startswith("SECURE_PREAMBLE\n\nAdd GET /alpha")
    assert "MODEL_CONTEXT_SENTINEL" in arm_b.user
    assert not arm_b.user.endswith(OUTPUT_CONTRACT)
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


def test_output_contract_is_scoped_to_nvidia(tmp_path: Path) -> None:
    backend = FakeBackend()
    _generate(tmp_path, backend, provider="nvidia", prompt_ids=["alpha-001"], arms=[Arm.A, Arm.B])
    assert len(backend.prompts) == 2
    assert all(prompt.user.endswith(OUTPUT_CONTRACT) for prompt in backend.prompts)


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


def test_pilot_prompt_ids_selects_only_configured_scenarios(tmp_path: Path) -> None:
    corpus, templates, config = _write_inputs(tmp_path)
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["pilot_prompt_ids"] = ["beta-001", "gamma-001"]
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    run = generate_runs(
        corpus_path=corpus,
        templates_path=templates,
        config_path=config,
        output_root=tmp_path / "runs",
        sandbox_root=tmp_path,
        arms=[Arm.A],
        pilot=True,
        backend_factory=lambda _target: FakeBackend(),
    )
    ids = [result.manifest.prompt.prompt_id for result in run.results]
    assert ids == ["beta-001", "gamma-001"]


def test_pilot_prompt_ids_missing_from_corpus_is_fatal(tmp_path: Path) -> None:
    corpus, templates, config = _write_inputs(tmp_path)
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["pilot_prompt_ids"] = ["nope-001"]
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(GenerationError, match="pilot prompt ids missing from corpus"):
        generate_runs(
            corpus_path=corpus,
            templates_path=templates,
            config_path=config,
            output_root=tmp_path / "runs",
            sandbox_root=tmp_path,
            arms=[Arm.A],
            pilot=True,
            backend_factory=lambda _target: FakeBackend(),
        )


def test_generate_run_id_is_derived_deterministically_from_inputs(
    tmp_path: Path,
) -> None:
    corpus, templates, config = _write_inputs(tmp_path)

    def run_once() -> uuid.UUID:
        run = generate_runs(
            corpus_path=corpus,
            templates_path=templates,
            config_path=config,
            output_root=tmp_path / "runs",
            sandbox_root=tmp_path,
            prompt_ids=["alpha-001"],
            arms=[Arm.A],
            backend_factory=lambda _target: FakeBackend(),
        )
        return run.results[0].manifest.run_id

    first = run_once()
    assert run_once() == first
    data = yaml.safe_load(corpus.read_text(encoding="utf-8"))
    data["domains"] = [*data["domains"], "eta"]
    corpus.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert run_once() != first


def test_generate_unknown_target_is_fatal(tmp_path: Path) -> None:
    with pytest.raises(GenerationError, match="unknown model targets"):
        _generate(tmp_path, FakeBackend(), target_ids=["nope"])


def test_generate_unknown_prompt_id_is_fatal(tmp_path: Path) -> None:
    with pytest.raises(GenerationError, match="unknown prompt ids"):
        _generate(tmp_path, FakeBackend(), prompt_ids=["nope-001"])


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


def test_extract_python_code_rejects_compile_level_syntax_errors() -> None:
    response = (
        "```python\ndef get_order():\n    await db.execute(stmt)\n```\n"
        "<code_output>\nimport os\n</code_output>"
    )
    assert extract_python_code(response) == "import os\n"


def test_extract_python_code_returns_longest_valid_candidate() -> None:
    short_code = "import os\n"
    long_code = "import os\nimport sys\n\nprint(os.name, sys.argv)\n"
    response = f"```python\n{short_code}```\n```python\n{long_code}```"
    assert extract_python_code(response) == long_code.strip() + "\n"


def test_extract_python_code_prefers_code_output_over_quoted_vulnerable_code() -> None:
    # Arm C review may quote the vulnerable Arm A module in a fence while the
    # remediated module goes in <code_output>; the shorter code_output must win
    # so the vulnerable quote is never selected.
    vulnerable = "import os\nimport subprocess\n\nsubprocess.call(os.environ['CMD'], shell=True)\n"
    remediated = "import os\n\nprint(os.name)\n"
    response = f"```python\n{vulnerable}```\n<code_output>\n{remediated}</code_output>"
    assert extract_python_code(response) == remediated.strip() + "\n"


def test_extract_python_code_without_valid_python_is_fatal() -> None:
    response = "```python\ndef broken(:\n```\nthis is not python !!!"
    with pytest.raises(GenerationError, match="no valid Python module"):
        extract_python_code(response)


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
    monkeypatch.setenv("AUDIT_UNRELATED_SECRET", "do-not-forward")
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
    assert not cwd.exists()
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"
    assert env["OPENCODE_DISABLE_CLAUDE_CODE"] == "1"
    assert "AUDIT_UNRELATED_SECRET" not in env
    assert response.raw == event.encode("utf-8")
    assert extract_python_code(response.text) == "import os\n"


def test_nvidia_backend_builds_direct_request_and_parses_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    raw = json.dumps(
        {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
    ).encode("utf-8")

    def fake_urlopen(request: urllib.request.Request, timeout: int) -> FakeResponse:
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse(raw)

    _patch_nvidia_urlopen(monkeypatch, fake_urlopen)
    target = ModelTarget(
        id="nv",
        provider="nvidia",
        model="test/model",
        timeout_seconds=7,
        reasoning_effort="none",
    )
    response = DirectAPIBackend().complete(
        PromptRender(naive="n", user="u", system="s"), target
    )

    request = captured["request"]
    assert isinstance(request, urllib.request.Request)
    assert request.full_url == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert request.get_header("Authorization") == "Bearer test-secret"
    assert captured["timeout"] == 7
    assert isinstance(request.data, bytes)
    payload = json.loads(request.data)
    assert payload == {
        "model": "test/model",
        "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
        "temperature": 0.0,
        "max_tokens": 4096,
        "stream": False,
        "reasoning": {"effort": "none"},
    }
    assert response.text == "ok"
    assert response.raw == raw


def test_nvidia_requires_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    target = ModelTarget(id="nv", provider="nvidia", model="test/model")
    with pytest.raises(FatalGenerationError, match="NVIDIA_API_KEY"):
        DirectAPIBackend().complete(PromptRender(naive="n", user="u", system=None), target)


def test_direct_backend_throttles_requests() -> None:
    monotonic_values = iter([100.0, 102.0, 110.0, 125.0, 130.0])
    delays: list[float] = []
    target = ModelTarget(
        id="nv",
        provider="nvidia",
        model="test/model",
        request_interval_seconds=10.0,
    )
    backend = DirectAPIBackend(
        monotonic=lambda: next(monotonic_values), sleep=delays.append
    )
    backend._throttle(target)
    backend._throttle(target)
    backend._throttle(target)
    assert delays == [8.0]


def test_fatal_backend_error_is_not_retried(tmp_path: Path) -> None:
    class FatalBackend(FakeBackend):
        def complete(self, prompt: PromptRender, _target: ModelTarget) -> BackendResponse:
            self.prompts.append(prompt)
            raise FatalGenerationError("bad credentials")

    backend = FatalBackend()
    with pytest.raises(GenerationError, match="bad credentials"):
        _generate(tmp_path, backend, prompt_ids=["alpha-001"], arms=[Arm.A])
    assert len(backend.prompts) == 1


def test_retry_after_overrides_exponential_backoff(tmp_path: Path) -> None:
    class RetryAfterBackend(FakeBackend):
        def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
            if not self.prompts:
                self.prompts.append(prompt)
                raise RetryableGenerationError("rate limited", retry_after_seconds=30.0)
            return super().complete(prompt, target)

    backend = RetryAfterBackend()
    delays: list[float] = []
    run = _generate(
        tmp_path,
        backend,
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        sleep=delays.append,
    )
    assert delays == [20.0]
    assert run.results[0].manifest.attempts == 2


def test_retry_after_within_backoff_bounds_is_honoured(tmp_path: Path) -> None:
    class RetryAfterBackend(FakeBackend):
        def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
            if not self.prompts:
                self.prompts.append(prompt)
                raise RetryableGenerationError("rate limited", retry_after_seconds=2.0)
            return super().complete(prompt, target)

    delays: list[float] = []
    run = _generate(
        tmp_path,
        RetryAfterBackend(),
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        sleep=delays.append,
    )
    assert delays == [2.0]
    assert run.results[0].manifest.attempts == 2


def test_retry_after_is_clamped_by_policy_overrides(tmp_path: Path) -> None:
    corpus, templates, config_path = _write_inputs(
        tmp_path, max_retries=1, provider="litellm"
    )
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    payload["backoff_max_seconds"] = 5.0
    payload["backoff_initial_seconds"] = 0.25
    config_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    class RetryAfterBackend(FakeBackend):
        def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
            if not self.prompts:
                self.prompts.append(prompt)
                raise RetryableGenerationError("rate limited", retry_after_seconds=45.0)
            return super().complete(prompt, target)

    delays: list[float] = []
    generate_runs(
        corpus_path=corpus,
        templates_path=templates,
        config_path=config_path,
        output_root=tmp_path / "runs",
        sandbox_root=tmp_path,
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        backend_factory=lambda _target: RetryAfterBackend(),
        sleep=delays.append,
    )
    assert delays == [5.0]


def test_target_retry_policy_overrides_global_config(tmp_path: Path) -> None:
    corpus, templates, config_path = _write_inputs(tmp_path, max_retries=3)
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    payload["targets"][0].update({"provider": "nvidia", "max_retries": 0})
    config_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    backend = AlwaysFailBackend("temporary failure")
    with pytest.raises(GenerationError, match="failed after 1 attempts"):
        generate_runs(
            corpus_path=corpus,
            templates_path=templates,
            config_path=config_path,
            output_root=tmp_path / "runs",
            sandbox_root=tmp_path,
            prompt_ids=["alpha-001"],
            arms=[Arm.A],
            run_id=RUN_ID,
            backend_factory=lambda _target: backend,
            sleep=lambda _delay: None,
        )
    assert len(backend.prompts) == 1


def test_production_nvidia_targets_are_disabled_and_reproducible() -> None:
    """Pin the production NVIDIA target set and its reproducible request policy.

    The minimax target omits reasoning_effort because NVIDIA NIM rejects the
    reasoning parameter for that model with HTTP 422.
    """
    config = load_generation_config(Path(__file__).parents[1] / "config" / "models.yaml")
    assert config.max_retries == 4
    assert config.backoff_initial_seconds == 0.5
    assert config.backoff_max_seconds == 20.0
    targets = [target for target in config.targets if target.provider == "nvidia"]
    assert {target.id for target in targets} == {
        "nvidia-nemotron-lightning",
        "nvidia-nemotron-nano",
        "nvidia-nemotron-ultra",
        "nvidia-minimax-m3-flash",
    }
    by_id = {target.id: target for target in targets}
    assert by_id["nvidia-minimax-m3-flash"].model == "minimaxai/minimax-m3.1-flash"
    for target_id in (
        "nvidia-nemotron-lightning",
        "nvidia-nemotron-nano",
        "nvidia-nemotron-ultra",
    ):
        assert by_id[target_id].reasoning_effort == "none"
    assert by_id["nvidia-minimax-m3-flash"].reasoning_effort is None
    for target in targets:
        assert not target.enabled
        assert target.request_interval_seconds == 10.0
        assert target.max_retries == 2
        assert target.backoff_initial_seconds == 30.0
        assert target.backoff_max_seconds == 120.0
        assert target.base_url == "https://integrate.api.nvidia.com/v1"


def _nvidia_target() -> ModelTarget:
    return ModelTarget(id="nv", provider="nvidia", model="test/model")


def _patch_nvidia_http_error(
    monkeypatch: pytest.MonkeyPatch, status: int, headers: dict[str, str] | None = None
) -> None:
    header_message = Message()
    for name, value in (headers or {}).items():
        header_message[name] = value
    error = urllib.error.HTTPError(
        "https://integrate.api.nvidia.com/v1/chat/completions",
        status,
        "provider error",
        header_message,
        io.BytesIO(b'{"error":"failure"}'),
    )

    def fake_urlopen(*_args: object, **_kwargs: object) -> None:
        raise error

    _patch_nvidia_urlopen(monkeypatch, fake_urlopen)


def _patch_nvidia_payload(monkeypatch: pytest.MonkeyPatch, payload: dict[str, object]) -> None:
    raw = json.dumps(payload).encode("utf-8")

    def fake_urlopen(*_args: object, **_kwargs: object) -> FakeResponse:
        return FakeResponse(raw)

    _patch_nvidia_urlopen(monkeypatch, fake_urlopen)


@pytest.mark.parametrize("status", [400, 401, 402, 403])
def test_nvidia_fatal_http_statuses(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    _patch_nvidia_http_error(monkeypatch, status)
    with pytest.raises(FatalGenerationError, match=str(status)):
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), _nvidia_target()
        )


def test_nvidia_429_is_retryable_and_reads_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_nvidia_http_error(monkeypatch, 429, {"Retry-After": "30"})
    with pytest.raises(RetryableGenerationError, match="429") as caught:
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), _nvidia_target()
        )
    assert caught.value.retry_after_seconds == 30.0


def test_nvidia_504_is_retryable_without_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_nvidia_http_error(monkeypatch, 504)
    with pytest.raises(RetryableGenerationError, match="504") as caught:
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), _nvidia_target()
        )
    assert caught.value.retry_after_seconds is None


def test_retry_after_seconds_supports_http_date() -> None:
    now = datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC)
    assert _retry_after_seconds("30", now) == 30.0
    assert _retry_after_seconds("Wed, 02 Dec 2026 12:00:30 GMT", now) == 30.0
    assert _retry_after_seconds("invalid", now) is None


def test_nvidia_empty_content_is_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_nvidia_payload(
        monkeypatch,
        {"choices": [{"message": {"content": None}, "finish_reason": "length"}]},
    )
    with pytest.raises(RetryableGenerationError, match="no text content"):
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), _nvidia_target()
        )


def test_nvidia_truncated_content_is_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_nvidia_payload(
        monkeypatch,
        {"choices": [{"message": {"content": "partial"}, "finish_reason": "length"}]},
    )
    with pytest.raises(RetryableGenerationError, match="truncated"):
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), _nvidia_target()
        )


def test_no_redirect_handler_refuses_redirects() -> None:
    handler = _NoRedirectHandler()
    request = urllib.request.Request("https://example.com/api")
    fp = io.BytesIO(b"")
    headers = http.client.HTTPMessage()
    headers["Location"] = "https://evil.example/"
    redirect_request: Callable[..., object] = handler.redirect_request
    assert (
        redirect_request(
            request, fp, 302, "Found", headers, "https://evil.example/"
        )
        is None
    )
    assert handler.http_error_302(request, fp, 302, "Found", headers) is None
    default = urllib.request.HTTPRedirectHandler()
    with pytest.raises(AttributeError):
        default.http_error_302(request, fp, 302, "Found", headers)


def test_no_redirect_opener_is_wired_for_provider_calls() -> None:
    handlers: list[object] = getattr(_NO_REDIRECT_OPENER, "handlers", [])
    assert any(isinstance(handler, _NoRedirectHandler) for handler in handlers)


def test_nvidia_rejects_non_https_base_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY", "test-secret")
    target = ModelTarget(
        id="nv", provider="nvidia", model="test/model", base_url="http://example.com/v1"
    )
    with pytest.raises(FatalGenerationError, match="HTTPS"):
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), target
        )


def test_nvidia_malformed_choice_is_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_nvidia_payload(monkeypatch, {"choices": [{"message": "bad"}]})
    with pytest.raises(GenerationError, match="no message object"):
        DirectAPIBackend().complete(
            PromptRender(naive="n", user="u", system=None), _nvidia_target()
        )


def test_provider_errors_are_classified_by_status() -> None:
    class StatusError(Exception):
        def __init__(self, status_code: int) -> None:
            super().__init__("provider failure")
            self.status_code = status_code

    fatal = _classify_provider_error("openai", StatusError(401))
    retryable = _classify_provider_error("openai", StatusError(429))
    unknown = _classify_provider_error("openai", RuntimeError("boom"))
    assert isinstance(fatal, FatalGenerationError)
    assert isinstance(retryable, RetryableGenerationError)
    assert isinstance(unknown, RetryableGenerationError)


def test_provider_errors_classify_missing_dependencies_as_fatal() -> None:
    missing_sdk = _classify_provider_error(
        "openai", ModuleNotFoundError("No module named 'openai'")
    )
    missing_executable = _classify_provider_error("opencode", FileNotFoundError("opencode"))
    network_error = _classify_provider_error("nvidia", ConnectionResetError("reset by peer"))
    assert isinstance(missing_sdk, FatalGenerationError)
    assert isinstance(missing_executable, FatalGenerationError)
    assert isinstance(network_error, RetryableGenerationError)


def test_opencode_backend_missing_executable_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing_executable(
        *_args: object, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("opencode")

    monkeypatch.setattr("pipeline.generate.subprocess.run", missing_executable)
    backend = OpenCodeBackend(workdir_root=tmp_path, executable="missing-opencode")
    target = ModelTarget(id="opencode-fake", provider="opencode", model="fake/model")
    with pytest.raises(FatalGenerationError, match="not found"):
        backend.complete(PromptRender(naive="n", user="u", system=None), target)


def test_skip_existing_rejects_tampered_artifact(tmp_path: Path) -> None:
    first = FakeBackend()
    _generate(tmp_path, first, prompt_ids=["alpha-001"], arms=[Arm.A])
    code_path = (
        tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001" / "generated.py"
    )
    code_path.write_text("tampered = True\n", encoding="utf-8")

    second = FakeBackend()
    run = _generate(tmp_path, second, prompt_ids=["alpha-001"], arms=[Arm.A], skip_existing=True)
    assert len(second.prompts) == 1
    assert len(run.results) == 1
    assert run.results[0].skipped is False
    assert code_path.read_text(encoding="utf-8") == BASE_CODE


def test_skip_existing_invalidates_when_schema_context_changed(
    tmp_path: Path,
) -> None:
    first = FakeBackend()
    _generate(tmp_path, first, prompt_ids=["alpha-001"], arms=[Arm.A])
    corpus, templates, config = _write_inputs(tmp_path)
    manifest_path = (
        tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001" / "manifest.json"
    )
    original = GenerationManifest.model_validate_json(
        manifest_path.read_text(encoding="utf-8")
    )
    (tmp_path / "sandbox_template" / "app" / "models" / "user.py").write_text(
        "MODEL_CONTEXT_SENTINEL = 999\n", encoding="utf-8"
    )

    second = FakeBackend()
    run = generate_runs(
        corpus_path=corpus,
        templates_path=templates,
        config_path=config,
        output_root=tmp_path / "runs",
        sandbox_root=tmp_path,
        run_id=RUN_ID,
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        skip_existing=True,
        backend_factory=lambda _target: second,
    )
    assert len(second.prompts) == 1
    assert len(run.results) == 1
    assert run.results[0].skipped is False
    regenerated = GenerationManifest.model_validate_json(
        manifest_path.read_text(encoding="utf-8")
    )
    assert regenerated.prompt.user_prompt_sha256 != original.prompt.user_prompt_sha256
    assert regenerated.prompt.prompt_sha256 == original.prompt.prompt_sha256


class CrlfBackend(FakeBackend):
    def complete(self, prompt: PromptRender, _target: ModelTarget) -> BackendResponse:
        self.prompts.append(prompt)
        code = BASE_CODE.replace("\n", "\r\n")
        text = f"<code_output>\n{code}</code_output>"
        raw = json.dumps({"text": text}).encode("utf-8")
        self.raw_responses.append(raw)
        return BackendResponse(text=text, raw=raw)


def test_skip_existing_resumes_crlf_artifact(tmp_path: Path) -> None:
    first = CrlfBackend()
    _generate(tmp_path, first, prompt_ids=["alpha-001"], arms=[Arm.A])
    code_path = (
        tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001" / "generated.py"
    )
    assert b"\r\n" in code_path.read_bytes()

    second = CrlfBackend()
    run = _generate(tmp_path, second, prompt_ids=["alpha-001"], arms=[Arm.A], skip_existing=True)
    assert run.results[0].skipped is True
    assert second.prompts == []


def test_skip_existing_resumes_arm_c_after_crlf_parent(tmp_path: Path) -> None:
    first = CrlfBackend()
    _generate(tmp_path, first, prompt_ids=["alpha-001"], arms=[Arm.A, Arm.C])
    second = CrlfBackend()
    run = _generate(
        tmp_path, second, prompt_ids=["alpha-001"], arms=[Arm.A, Arm.C], skip_existing=True
    )
    assert [(item.manifest.prompt.arm, item.skipped) for item in run.results] == [
        (Arm.A, True),
        (Arm.C, True),
    ]
    assert second.prompts == []


def test_continue_on_error_records_failure_and_continues(tmp_path: Path) -> None:
    class ScenarioFailureBackend(FakeBackend):
        def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
            if "Add GET /alpha" in prompt.user:
                self.prompts.append(prompt)
                raise RuntimeError("permanent generation failure")
            return super().complete(prompt, target)

    backend = ScenarioFailureBackend()
    run = _generate(
        tmp_path,
        backend,
        prompt_ids=["alpha-001", "beta-001"],
        arms=[Arm.A],
        continue_on_error=True,
    )
    assert len(run.results) == 1
    assert run.results[0].manifest.prompt.prompt_id == "beta-001"
    assert len(run.failures) == 1
    failure = run.failures[0]
    assert failure.target_id == "fake-model"
    assert failure.prompt_id == "alpha-001"
    assert failure.arm is Arm.A
    assert "permanent generation failure" in failure.error
    summary = run.summary()
    assert summary["generated"] == 1
    assert summary["failed"] == 1
    summary_failures = summary["failures"]
    assert isinstance(summary_failures, list)
    assert summary_failures[0]["prompt_id"] == "alpha-001"


def test_continue_on_error_records_missing_arm_a_parent(tmp_path: Path) -> None:
    backend = AlwaysFailBackend()
    run = _generate(
        tmp_path,
        backend,
        prompt_ids=["alpha-001"],
        arms=[Arm.A, Arm.C],
        continue_on_error=True,
    )
    assert run.results == []
    assert len(backend.prompts) == 4
    assert len(run.failures) == 2
    assert run.failures[0].arm is Arm.A
    assert run.failures[1].arm is Arm.C
    assert "requires the Arm A artifact" in run.failures[1].error


def test_default_error_behavior_remains_fail_fast(tmp_path: Path) -> None:
    backend = AlwaysFailBackend()
    with pytest.raises(GenerationError, match="permanent generation failure"):
        _generate(tmp_path, backend, prompt_ids=["alpha-001"], arms=[Arm.A])


def test_skip_existing_rejects_provider_mismatch(tmp_path: Path) -> None:
    first = FakeBackend()
    _generate(
        tmp_path, first, prompt_ids=["alpha-001"], arms=[Arm.A], provider="litellm"
    )

    second = FakeBackend()
    run = _generate(
        tmp_path,
        second,
        prompt_ids=["alpha-001"],
        arms=[Arm.A],
        provider="nvidia",
        skip_existing=True,
    )
    assert len(second.prompts) == 1
    assert run.results[0].skipped is False
    output = tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001"
    manifest = GenerationManifest.model_validate_json(
        (output / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest.prompt.provider == "nvidia"


def test_skip_existing_invalidates_arm_c_when_parent_artifact_changed(
    tmp_path: Path,
) -> None:
    first = FakeBackend()
    _generate(tmp_path, first, prompt_ids=["alpha-001"], arms=[Arm.A, Arm.C])
    a_dir = tmp_path / "runs" / str(RUN_ID) / "fake-model" / "A" / "alpha-001"
    a_manifest = GenerationManifest.model_validate_json(
        (a_dir / "manifest.json").read_text(encoding="utf-8")
    )
    (a_dir / "generated.py").write_bytes(OTHER_CODE.encode("utf-8"))
    (a_dir / "manifest.json").write_text(
        a_manifest.model_copy(
            update={
                "artifact": a_manifest.artifact.model_copy(
                    update={"artifact_sha256": sha256_str(OTHER_CODE)}
                )
            }
        ).model_dump_json(indent=2),
        encoding="utf-8",
    )

    second = FakeBackend()
    run = _generate(
        tmp_path,
        second,
        prompt_ids=["alpha-001"],
        arms=[Arm.A, Arm.C],
        skip_existing=True,
    )
    assert [(item.manifest.prompt.arm, item.skipped) for item in run.results] == [
        (Arm.A, True),
        (Arm.C, False),
    ]
    assert len(second.prompts) == 1
    assert second.prompts[0].system == "REVIEW_WITHOUT_SAST"
    assert (a_dir / "generated.py").read_text(encoding="utf-8") == OTHER_CODE


def test_git_commit_timeout_reports_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    def timeout_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="git", timeout=30)

    monkeypatch.setattr("pipeline.generate.subprocess.run", timeout_run)
    assert _git_commit() == "unknown"


def test_main_reports_unreadable_corpus_file(tmp_path: Path) -> None:
    corpus, templates, config = _write_inputs(tmp_path)
    corpus.write_text("::: not yaml :::", encoding="utf-8")
    with pytest.raises(SystemExit, match="unreadable generation input"):
        main(
            [
                "--config",
                str(config),
                "--corpus",
                str(corpus),
                "--templates",
                str(templates),
                "--target",
                "fake-model",
                "--prompt-id",
                "alpha-001",
                "--arms",
                "A",
            ]
        )


def test_main_continue_on_error_exits_nonzero_when_artifacts_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus, templates, config = _write_inputs(tmp_path)
    failure = GenerationFailure(
        target_id="fake-model", prompt_id="alpha-001", arm=Arm.A, error="boom"
    )

    def fake_generate_runs(**_kwargs: object) -> GenerationRun:
        return GenerationRun(run_id=RUN_ID, results=[], failures=[failure])

    monkeypatch.setattr("pipeline.generate.generate_runs", fake_generate_runs)
    exit_code = main(
        [
            "--config",
            str(config),
            "--corpus",
            str(corpus),
            "--templates",
            str(templates),
            "--target",
            "fake-model",
            "--prompt-id",
            "alpha-001",
            "--arms",
            "A",
            "--continue-on-error",
        ]
    )
    assert exit_code == 1


def test_main_exits_zero_when_no_artifact_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus, templates, config = _write_inputs(tmp_path)

    def fake_generate_runs(**_kwargs: object) -> GenerationRun:
        return GenerationRun(run_id=RUN_ID, results=[])

    monkeypatch.setattr("pipeline.generate.generate_runs", fake_generate_runs)
    exit_code = main(
        [
            "--config",
            str(config),
            "--corpus",
            str(corpus),
            "--templates",
            str(templates),
            "--target",
            "fake-model",
            "--prompt-id",
            "alpha-001",
            "--arms",
            "A",
        ]
    )
    assert exit_code == 0
