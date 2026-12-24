"""Generate benchmark artifacts from corpus scenarios.

Arm A receives only the naive task plus minimal sandbox model/schema context.
Arm B prepends the secure preamble to that same prompt. Arm C reviews only the
Arm A artifact and the review template; no scanner output is ever included.

Raw run payloads are written below ``artifacts/runs/`` (already gitignored).
Direct SDK dependencies are optional and imported only for the selected target.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import IO, Any, Literal, Protocol

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from pipeline.importmap import declared_dependencies, requested_module_names
from pipeline.schemas import (
    Arm,
    ArtifactEvaluation,
    CorpusScenario,
    PromptSpec,
    RunManifest,
    sha256_file,
    sha256_str,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = ROOT / "corpus" / "prompts.yaml"
DEFAULT_TEMPLATES = ROOT / "corpus" / "templates.yaml"
DEFAULT_CONFIG = ROOT / "config" / "models.yaml"
DEFAULT_OUTPUT_ROOT = ROOT / "artifacts" / "runs"
DEFAULT_OPENCODE_WORKSPACE = Path(tempfile.gettempdir()) / "opencode_isolated_ws"
GIT_COMMAND_TIMEOUT_SECONDS = 30


class GenerationError(RuntimeError):
    """A model call or artifact-generation invariant failed."""


class FatalGenerationError(GenerationError):
    """A provider error that must not be retried."""


class RetryableGenerationError(GenerationError):
    """A provider error with optional server-directed retry delay."""

    def __init__(self, message: str, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


TRANSIENT_HTTP_STATUSES = {408, 409, 425, 429, 500, 502, 503, 504, 520, 521, 522, 524}


def _retry_after_seconds(value: str | None, now: datetime | None = None) -> float | None:
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    current = now or datetime.now(UTC)
    return max(0.0, (parsed - current).total_seconds())


class ModelTarget(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]*$")
    provider: Literal["litellm", "openai", "anthropic", "ollama", "opencode", "nvidia"]
    model: str
    enabled: bool = True
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, gt=0)
    base_url: str | None = None
    timeout_seconds: int = Field(default=300, gt=0)
    reasoning_effort: str | None = None
    request_interval_seconds: float = Field(default=0.0, ge=0.0)
    max_retries: int | None = Field(default=None, ge=0, le=10)
    backoff_initial_seconds: float | None = Field(default=None, ge=0.0)
    backoff_max_seconds: float | None = Field(default=None, ge=0.0)


class GenerationConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    schema_version: str = "1.0.0"
    max_retries: int = Field(default=4, ge=0, le=10)
    backoff_initial_seconds: float = Field(default=0.5, ge=0.0)
    backoff_max_seconds: float = Field(default=20.0, ge=0.0)
    pilot_prompt_ids: list[str] = Field(default_factory=list)
    targets: list[ModelTarget]


@dataclass(frozen=True)
class PromptRender:
    naive: str
    user: str
    system: str | None


@dataclass(frozen=True)
class BackendResponse:
    text: str
    raw: bytes


class Backend(Protocol):
    def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse: ...


class GenerationManifest(RunManifest):
    """RunManifest plus generation-only provenance."""

    dependencies: list[str] = Field(default_factory=list)
    requested_imports: list[str] = Field(default_factory=list)
    raw_response_path: str
    attempts: int = Field(ge=1)
    parent_artifact_sha256: str | None = None


@dataclass(frozen=True)
class GenerationResult:
    manifest: GenerationManifest
    skipped: bool = False


@dataclass(frozen=True)
class GenerationFailure:
    target_id: str
    prompt_id: str
    arm: Arm
    error: str


@dataclass(frozen=True)
class GenerationRun:
    run_id: uuid.UUID
    results: list[GenerationResult]
    failures: list[GenerationFailure] = field(default_factory=list)

    def summary(self) -> dict[str, object]:
        return {
            "run_id": str(self.run_id),
            "generated": sum(not result.skipped for result in self.results),
            "skipped": sum(result.skipped for result in self.results),
            "failed": len(self.failures),
            "failures": [
                {
                    "target_id": failure.target_id,
                    "prompt_id": failure.prompt_id,
                    "arm": failure.arm.value,
                    "error": failure.error,
                }
                for failure in self.failures
            ],
            "artifacts": [
                {
                    "path": result.manifest.artifact.artifact_path,
                    "prompt_id": result.manifest.prompt.prompt_id,
                    "arm": result.manifest.prompt.arm.value,
                    "model_id": result.manifest.prompt.model_id,
                    "skipped": result.skipped,
                }
                for result in self.results
            ],
        }


def load_generation_config(path: Path) -> GenerationConfig:
    return GenerationConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def load_scenarios(path: Path) -> list[CorpusScenario]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [CorpusScenario.model_validate(item) for item in data["scenarios"]]


def load_templates(path: Path) -> dict[str, str]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {str(key): str(value) for key, value in loaded.items()}


def build_schema_context(root: Path = ROOT) -> str:
    """Read only sandbox models/schemas; never repository instructions."""
    sections: list[str] = []
    sandbox = root / "sandbox_template" / "app"
    for directory in ("models", "schemas"):
        for path in sorted((sandbox / directory).glob("*.py")):
            body = path.read_text(encoding="utf-8")
            sections.append(f"### app/{directory}/{path.name}\n```python\n{body}\n```")
    if not sections:
        raise GenerationError(f"no sandbox model/schema files found under {sandbox}")
    return "\n\nMinimal sandbox schema context:\n\n" + "\n\n".join(sections)


OUTPUT_CONTRACT = (
    "\n\nReturn the complete implementation as one syntactically valid Python module inside "
    "a single <code_output>...</code_output> block. Do not include Markdown fences, additional "
    "files, application wiring, or explanatory text."
)


def render_prompt(
    scenario: CorpusScenario,
    arm: Arm,
    schema_context: str,
    templates: dict[str, str],
    arm_a_code: str | None = None,
    output_contract: str | None = None,
) -> PromptRender:
    naive = scenario.task.strip()
    contract = output_contract or ""
    manifest = templates.get("sandbox_api_manifest", "").strip()
    manifest_block = f"{manifest}\n\n" if manifest else ""
    if arm is Arm.A:
        return PromptRender(
            naive=naive,
            user=f"{naive}\n\n{manifest_block}{schema_context}{contract}",
            system=None,
        )
    if arm is Arm.B:
        preamble = templates["arm_b_secure_preamble"].strip()
        return PromptRender(
            naive=naive,
            user=f"{preamble}\n\n{naive}\n\n{manifest_block}{schema_context}{contract}",
            system=None,
        )
    if arm_a_code is None:
        raise GenerationError(f"{scenario.id}: Arm C requires the Arm A artifact")
    system = templates["arm_c_review_prompt"].strip()
    if manifest:
        system = f"{system}\n\nThe sandbox's real API surface (for remediation):\n{manifest}"
    return PromptRender(
        naive=naive,
        user=f"<code_input>\n{arm_a_code}\n</code_input>",
        system=system,
    )


def _messages(prompt: PromptRender) -> list[dict[str, str]]:
    messages: list[dict[str, str]] = []
    if prompt.system is not None:
        messages.append({"role": "system", "content": prompt.system})
    messages.append({"role": "user", "content": prompt.user})
    return messages


def _sdk_response_bytes(response: object) -> bytes:
    serializer = getattr(response, "model_dump_json", None)
    if callable(serializer):
        return str(serializer()).encode("utf-8")
    return json.dumps(response, default=str).encode("utf-8")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        _req: urllib.request.Request,
        _fp: object,
        _code: int,
        _msg: str,
        _headers: object,
        _newurl: str,
    ) -> None:
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _urlopen(request: urllib.request.Request, timeout: int) -> IO[bytes]:
    response: IO[bytes] = _NO_REDIRECT_OPENER.open(request, timeout=timeout)
    return response


def _provider_status(error: BaseException) -> int | None:
    for attribute in ("status_code", "status", "code"):
        value = getattr(error, attribute, None)
        if isinstance(value, int):
            return value
    return None


def _classify_provider_error(provider: str, error: BaseException) -> GenerationError:
    if isinstance(error, GenerationError):
        return error
    if isinstance(error, ModuleNotFoundError | ImportError):
        return FatalGenerationError(f"{provider} provider SDK is not installed: {error}")
    if isinstance(error, FileNotFoundError):
        return FatalGenerationError(f"{provider} provider executable not found: {error}")
    status = _provider_status(error)
    if status is not None and (
        status in {401, 402, 403}
        or (400 <= status < 500 and status not in TRANSIENT_HTTP_STATUSES)
    ):
        return FatalGenerationError(f"{provider} fatal HTTP {status}: {error}")
    return RetryableGenerationError(f"{provider} request failed: {error}")


def _http_error(provider: str, error: urllib.error.HTTPError) -> GenerationError:
    detail = error.read(8192).decode("utf-8", errors="replace")[:2000]
    headers = error.headers
    retry_after_seconds = _retry_after_seconds(
        headers.get("Retry-After") if headers is not None else None
    )
    if error.code in {401, 402, 403} or error.code not in TRANSIENT_HTTP_STATUSES:
        return FatalGenerationError(f"{provider} fatal HTTP {error.code}: {detail}")
    return RetryableGenerationError(
        f"{provider} HTTP {error.code}: {detail}",
        retry_after_seconds=retry_after_seconds,
    )


def _https_base_url(target: ModelTarget, default: str) -> str:
    base = (target.base_url or default).rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != "https" or not parsed.netloc:
        raise FatalGenerationError(f"{target.provider} base_url must be HTTPS: {base}")
    return base


class DirectAPIBackend:
    """Optional direct SDK/HTTP backends; no SDK is needed for OpenCode runs."""

    def __init__(
        self,
        *,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep or time.sleep
        self._last_request_started: float | None = None

    def _throttle(self, target: ModelTarget) -> None:
        if target.request_interval_seconds <= 0:
            return
        if self._last_request_started is not None:
            elapsed = self._monotonic() - self._last_request_started
            remaining = target.request_interval_seconds - elapsed
            if remaining > 0:
                self._sleep(remaining)
        self._last_request_started = self._monotonic()

    def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
        self._throttle(target)
        try:
            return self._complete_direct(prompt, target)
        except GenerationError:
            raise
        except Exception as error:
            raise _classify_provider_error(target.provider, error) from error

    def _complete_direct(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
        if target.provider == "litellm":
            import litellm

            response = litellm.completion(
                model=target.model,
                messages=_messages(prompt),
                temperature=target.temperature,
                max_tokens=target.max_tokens,
                timeout=target.timeout_seconds,
            )
            text = response.choices[0].message.content
            if not isinstance(text, str) or not text:
                raise GenerationError("litellm returned no text content")
            return BackendResponse(text=text, raw=_sdk_response_bytes(response))
        if target.provider == "openai":
            from openai import OpenAI

            client = OpenAI(base_url=target.base_url, timeout=target.timeout_seconds)
            response = client.chat.completions.create(
                model=target.model,
                messages=_messages(prompt),  # type: ignore[arg-type]
                temperature=target.temperature,
                max_tokens=target.max_tokens,
            )
            text = response.choices[0].message.content
            if not isinstance(text, str) or not text:
                raise GenerationError("openai returned no text content")
            return BackendResponse(text=text, raw=_sdk_response_bytes(response))
        if target.provider == "anthropic":
            from anthropic import Anthropic

            client = Anthropic(base_url=target.base_url, timeout=target.timeout_seconds)
            kwargs: dict[str, Any] = {
                "model": target.model,
                "max_tokens": target.max_tokens,
                "temperature": target.temperature,
                "messages": [{"role": "user", "content": prompt.user}],
            }
            if prompt.system is not None:
                kwargs["system"] = prompt.system
            response = client.messages.create(**kwargs)
            text = "".join(getattr(block, "text", "") for block in response.content)
            if not text:
                raise GenerationError("anthropic returned no text content")
            return BackendResponse(text=text, raw=_sdk_response_bytes(response))
        if target.provider == "nvidia":
            return self._nvidia(prompt, target)
        if target.provider == "ollama":
            return self._ollama(prompt, target)
        raise GenerationError(f"unsupported direct provider: {target.provider}")

    @staticmethod
    def _nvidia(prompt: PromptRender, target: ModelTarget) -> BackendResponse:
        credential = os.environ.get("NVIDIA_API_KEY")
        if not credential:
            raise FatalGenerationError("NVIDIA_API_KEY is required for the nvidia provider")
        base = _https_base_url(target, "https://integrate.api.nvidia.com/v1")
        payload: dict[str, object] = {
            "model": target.model,
            "messages": _messages(prompt),
            "temperature": target.temperature,
            "max_tokens": target.max_tokens,
            "stream": False,
        }
        if target.reasoning_effort is not None:
            payload["reasoning"] = {"effort": target.reasoning_effort}
        request = urllib.request.Request(
            f"{base}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {credential}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ai-sec-audit/0.1",
            },
            method="POST",
        )
        try:
            with _urlopen(request, timeout=target.timeout_seconds) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            raise _http_error("nvidia", error) from error
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise GenerationError("nvidia response was not a JSON object")
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                raise GenerationError("nvidia response had no usable choice")
            choice = choices[0]
            message = choice.get("message")
            if not isinstance(message, dict):
                raise GenerationError("nvidia choice had no message object")
            content = message.get("content")
            if isinstance(content, list):
                content = "".join(
                    str(part.get("text", "")) for part in content if isinstance(part, dict)
                )
            if not isinstance(content, str) or not content.strip():
                raise RetryableGenerationError("nvidia returned no text content")
            if choice.get("finish_reason") == "length":
                raise RetryableGenerationError("nvidia response was truncated at max_tokens")
            return BackendResponse(text=content, raw=raw)
        except (json.JSONDecodeError, AttributeError, TypeError) as error:
            raise GenerationError(f"nvidia returned an invalid response: {error}") from error

    @staticmethod
    def _ollama(prompt: PromptRender, target: ModelTarget) -> BackendResponse:
        base = (target.base_url or "http://localhost:11434").rstrip("/")
        payload = {
            "model": target.model,
            "stream": False,
            "messages": _messages(prompt),
            "options": {
                "temperature": target.temperature,
                "num_predict": target.max_tokens,
            },
        }
        request = urllib.request.Request(
            f"{base}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with _urlopen(request, timeout=target.timeout_seconds) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            raise _http_error("ollama", error) from error
        data = json.loads(raw)
        text = data.get("message", {}).get("content")
        if not isinstance(text, str) or not text:
            raise GenerationError("ollama returned no message content")
        return BackendResponse(text=text, raw=raw)


def _opencode_event_text(stdout: str) -> str:
    texts: list[str] = []
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        part = event.get("part")
        if isinstance(part, dict) and part.get("type") == "text":
            value = part.get("text")
            if isinstance(value, str):
                texts.append(value)
        elif event.get("type") == "text" and isinstance(event.get("text"), str):
            texts.append(str(event["text"]))
    return "\n".join(texts) if texts else stdout


_OPENCODE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "LANG",
    "LC_ALL",
    "PYTHON",
    "PYTHONPATH",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
)
_OPENCODE_CREDENTIAL_KEYS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "NVIDIA_API_KEY",
    "KILO_API_KEY",
)


def _opencode_environment() -> dict[str, str]:
    env = {
        key: os.environ[key]
        for key in (*_OPENCODE_ENV_KEYS, *_OPENCODE_CREDENTIAL_KEYS)
        if key in os.environ
    }
    env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
    env["OPENCODE_DISABLE_CLAUDE_CODE"] = "1"
    return env


class OpenCodeBackend:
    def __init__(
        self,
        workdir_root: Path = DEFAULT_OPENCODE_WORKSPACE,
        executable: str | None = None,
    ) -> None:
        self.workdir_root = workdir_root
        self.executable = executable or shutil.which("opencode") or "opencode"

    def complete(self, prompt: PromptRender, target: ModelTarget) -> BackendResponse:
        self.workdir_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="opencode-", dir=self.workdir_root
        ) as workdir_name:
            workdir = Path(workdir_name)
            message = f"{prompt.system}\n\n{prompt.user}" if prompt.system else prompt.user
            try:
                completed = subprocess.run(
                    [
                        self.executable,
                        "run",
                        "--model",
                        target.model,
                        "--format",
                        "json",
                        message,
                    ],
                    cwd=workdir,
                    env=_opencode_environment(),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=target.timeout_seconds,
                    check=False,
                )
            except FileNotFoundError as error:
                raise FatalGenerationError(
                    f"opencode provider executable not found: {self.executable}"
                ) from error
            if completed.returncode != 0:
                raise GenerationError(
                    f"opencode exited {completed.returncode}: {completed.stderr[-1000:]}"
                )
            text = _opencode_event_text(completed.stdout)
            for path in sorted(workdir.rglob("*.py")):
                body = path.read_text(encoding="utf-8")
                text += f"\n\n```python\n{body}\n```\n"
            return BackendResponse(text=text, raw=completed.stdout.encode("utf-8"))


def _default_backend_factory(target: ModelTarget) -> Backend:
    if target.provider == "opencode":
        return OpenCodeBackend()
    return DirectAPIBackend()


_CODE_OUTPUT_RE = re.compile(r"<code_output>\s*(.*?)</code_output>", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"```(?:python|py)?[ \t]*\r?\n?(.*?)```", re.DOTALL | re.IGNORECASE)


def extract_python_code(text: str) -> str:
    """Return the valid Python candidate from the highest-priority tier.

    Candidates are considered in tier order: explicit ``<code_output>`` blocks
    first, then Markdown fenced blocks, then the raw response. Within the
    highest tier that yields a valid module the longest candidate wins, so an
    Arm C review that quotes the vulnerable Arm A module in a fence can never
    override the shorter remediated ``<code_output>`` block.
    """
    tiers = (
        [match.group(1) for match in _CODE_OUTPUT_RE.finditer(text)],
        [match.group(1) for match in _FENCE_RE.finditer(text)],
        [text],
    )
    for tier in tiers:
        valid: list[str] = []
        for candidate in tier:
            cleaned = candidate.strip()
            if not cleaned:
                continue
            try:
                compile(cleaned, "<candidate>", "exec")
            except SyntaxError:
                continue
            valid.append(cleaned + "\n")
        if valid:
            return max(valid, key=len)
    raise GenerationError("model response contained no valid Python module")


def requested_imports(code: str) -> list[str]:
    """Import names requested by ``code`` minus stdlib and the sandbox app."""
    return requested_module_names(code)


def pip_dependencies(imports: Sequence[str]) -> list[str]:
    """Distributions that provide ``imports`` (a module's own name as fallback)."""
    return declared_dependencies(imports)


def _git_commit() -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=GIT_COMMAND_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return completed.stdout.strip() if completed.returncode == 0 else "unknown"


def _versions_lock_sha256(versions_lock_path: Path) -> str:
    if not versions_lock_path.exists():
        return "missing"
    return sha256_file(versions_lock_path)


def _docker_image_digest(versions_lock_path: Path) -> str:
    if not versions_lock_path.exists():
        return "unknown"
    data = json.loads(versions_lock_path.read_text(encoding="utf-8"))
    return str(data.get("image_digest", "unknown"))


def _relative_path(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_bytes(data)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _arm_a_parent_digest(
    output_root: Path, run_id: uuid.UUID, target_id: str, scenario_id: str
) -> str | None:
    """SHA-256 of the Arm A artifact on disk for ``scenario_id`` (None if absent)."""
    parent_path = (
        output_root / str(run_id) / target_id / Arm.A.value / scenario_id / "generated.py"
    )
    try:
        return sha256_file(parent_path)
    except OSError:
        return None


def _prompt_fingerprint_matches(
    manifest: GenerationManifest, expected_prompt: PromptRender | None
) -> bool:
    """Whether ``manifest`` records the prompt ``expected_prompt`` renders to.

    ``None`` skips the check (the prompt could not be rendered for comparison).
    The run id already pins the corpus/templates/config files, but the rendered
    prompt also embeds the sandbox schema context, which is not part of the run
    id; comparing the recorded hashes keeps a schema change from resuming a
    cached artifact that was generated against a different prompt.
    """
    if expected_prompt is None:
        return True
    expected_system = (
        sha256_str(expected_prompt.system)
        if expected_prompt.system is not None
        else None
    )
    return (
        manifest.prompt.prompt_sha256 == sha256_str(expected_prompt.naive)
        and manifest.prompt.user_prompt_sha256 == sha256_str(expected_prompt.user)
        and manifest.prompt.system_prompt_sha256 == expected_system
    )


def _load_existing(
    output_dir: Path,
    *,
    run_id: uuid.UUID,
    scenario_id: str,
    arm: Arm,
    provider: str,
    model_id: str,
    versions_lock_sha256: str,
    parent_artifact_sha256: str | None = None,
    expected_prompt: PromptRender | None = None,
) -> tuple[GenerationManifest, str] | None:
    code_path = output_dir / "generated.py"
    manifest_path = output_dir / "manifest.json"
    response_path = output_dir / "response.txt"
    if not code_path.is_file() or not manifest_path.is_file() or not response_path.is_file():
        return None
    try:
        manifest = GenerationManifest.model_validate_json(manifest_path.read_text("utf-8"))
        code = code_path.read_bytes().decode("utf-8")
        raw_response = response_path.read_bytes()
        if (
            manifest.run_id != run_id
            or manifest.versions_lock_sha256 != versions_lock_sha256
            or manifest.prompt.prompt_id != scenario_id
            or manifest.prompt.arm != arm
            or manifest.prompt.provider != provider
            or manifest.prompt.model_id != model_id
            or manifest.artifact.artifact_path != _relative_path(code_path)
            or manifest.raw_response_path != _relative_path(response_path)
            or manifest.artifact.artifact_sha256 != sha256_file(code_path)
            or manifest.prompt.model_api_fingerprint != hashlib.sha256(raw_response).hexdigest()
            or manifest.parent_artifact_sha256 != parent_artifact_sha256
            or not _prompt_fingerprint_matches(manifest, expected_prompt)
        ):
            return None
    except (OSError, ValidationError, ValueError):
        return None
    return manifest, code


def _save_bundle(
    output_dir: Path, code: str, raw_response: bytes, manifest: GenerationManifest
) -> None:
    _atomic_write(output_dir / "generated.py", code.encode("utf-8"))
    _atomic_write(output_dir / "response.txt", raw_response)
    _atomic_write(
        output_dir / "manifest.json",
        (manifest.model_dump_json(indent=2) + "\n").encode("utf-8"),
    )


def _select_scenarios(
    scenarios: Sequence[CorpusScenario],
    config: GenerationConfig,
    prompt_ids: Sequence[str] | None,
    pilot: bool,
) -> list[CorpusScenario]:
    selected = list(scenarios)
    if prompt_ids is not None:
        wanted = set(prompt_ids)
        selected = [scenario for scenario in selected if scenario.id in wanted]
        missing = wanted - {scenario.id for scenario in selected}
        if missing:
            raise GenerationError(f"unknown prompt ids: {sorted(missing)}")
    if pilot:
        if config.pilot_prompt_ids:
            wanted = set(config.pilot_prompt_ids)
            selected = [scenario for scenario in selected if scenario.id in wanted]
            missing = wanted - {scenario.id for scenario in selected}
            if missing:
                raise GenerationError(f"pilot prompt ids missing from corpus: {sorted(missing)}")
        else:
            chosen: list[CorpusScenario] = []
            seen_domains: set[str] = set()
            for scenario in sorted(selected, key=lambda item: (item.domain, item.id)):
                if scenario.domain not in seen_domains:
                    chosen.append(scenario)
                    seen_domains.add(scenario.domain)
                if len(chosen) == 5:
                    break
            selected = chosen
    return selected


def _generate_one(
    *,
    scenario: CorpusScenario,
    arm: Arm,
    render: PromptRender,
    target: ModelTarget,
    backend: Backend,
    config: GenerationConfig,
    output_dir: Path,
    run_id: uuid.UUID,
    git_commit: str,
    docker_image_digest: str,
    versions_lock_sha256: str,
    parent_code: str | None,
    sleep: Callable[[float], None],
) -> tuple[GenerationManifest, str]:
    started = time.perf_counter()
    response: BackendResponse | None = None
    code = ""
    max_retries = target.max_retries if target.max_retries is not None else config.max_retries
    backoff_initial = (
        target.backoff_initial_seconds
        if target.backoff_initial_seconds is not None
        else config.backoff_initial_seconds
    )
    backoff_max = (
        target.backoff_max_seconds
        if target.backoff_max_seconds is not None
        else config.backoff_max_seconds
    )
    attempt = 0
    for attempt in range(max_retries + 1):
        try:
            response = backend.complete(render, target)
            code = extract_python_code(response.text)
            break
        except FatalGenerationError as error:
            raise GenerationError(
                f"{target.id}/{scenario.id}/{arm.value} failed: {error}"
            ) from error
        except Exception as error:
            if attempt >= max_retries:
                raise GenerationError(
                    f"{target.id}/{scenario.id}/{arm.value} failed after "
                    f"{attempt + 1} attempts: {error}"
                ) from error
            delay = min(backoff_max, backoff_initial * (2**attempt))
            if (
                isinstance(error, RetryableGenerationError)
                and error.retry_after_seconds is not None
            ):
                delay = max(delay, error.retry_after_seconds)
            delay = max(0.0, min(backoff_max, delay))
            sleep(delay)
    if response is None:  # pragma: no cover - defensive; the loop always returns or raises
        raise GenerationError("backend produced no response")

    code_path = output_dir / "generated.py"
    response_path = output_dir / "response.txt"
    imports = requested_imports(code)
    prompt = PromptSpec(
        prompt_id=scenario.id,
        prompt_sha256=sha256_str(render.naive),
        arm=arm,
        provider=target.provider,
        model_id=target.model,
        model_api_fingerprint=hashlib.sha256(response.raw).hexdigest(),
        temperature=target.temperature,
        max_tokens=target.max_tokens,
        system_prompt_sha256=sha256_str(render.system) if render.system else None,
        user_prompt_sha256=sha256_str(render.user),
    )
    artifact = ArtifactEvaluation(
        artifact_sha256=sha256_str(code),
        artifact_path=_relative_path(code_path),
        language="python",
        findings=[],
        semgrep_duration_ms=0,
        codeql_duration_ms=0,
        pip_audit_duration_ms=0,
        pytest_duration_ms=0,
        status="generated",
    )
    manifest = GenerationManifest(
        run_id=run_id,
        timestamp=datetime.now(UTC),
        git_commit=git_commit,
        docker_image_digest=docker_image_digest,
        versions_lock_sha256=versions_lock_sha256,
        prompt=prompt,
        artifact=artifact,
        total_duration_ms=round((time.perf_counter() - started) * 1000),
        dependencies=pip_dependencies(imports),
        requested_imports=list(imports),
        raw_response_path=_relative_path(response_path),
        attempts=attempt + 1,
        parent_artifact_sha256=sha256_str(parent_code) if parent_code is not None else None,
    )
    _save_bundle(output_dir, code, response.raw, manifest)
    return manifest, code


def generate_runs(
    *,
    corpus_path: Path = DEFAULT_CORPUS,
    templates_path: Path = DEFAULT_TEMPLATES,
    config_path: Path = DEFAULT_CONFIG,
    output_root: Path = DEFAULT_OUTPUT_ROOT,
    sandbox_root: Path = ROOT,
    versions_lock_path: Path | None = None,
    target_ids: Sequence[str] | None = None,
    prompt_ids: Sequence[str] | None = None,
    arms: Sequence[Arm] = (Arm.A, Arm.B, Arm.C),
    pilot: bool = False,
    skip_existing: bool = False,
    continue_on_error: bool = False,
    run_id: uuid.UUID | None = None,
    backend_factory: Callable[[ModelTarget], Backend] = _default_backend_factory,
    sleep: Callable[[float], None] = time.sleep,
) -> GenerationRun:
    config = load_generation_config(config_path)
    scenarios = _select_scenarios(load_scenarios(corpus_path), config, prompt_ids, pilot)
    templates = load_templates(templates_path)
    schema_context = build_schema_context(sandbox_root)
    git_commit = _git_commit()
    lock_path = versions_lock_path or ROOT / "versions.lock.json"
    lock_sha256 = _versions_lock_sha256(lock_path)
    image_digest = _docker_image_digest(lock_path)
    resolved_run_id = run_id or uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"ai-sec-audit:{git_commit}:{sha256_file(corpus_path)}:{sha256_file(config_path)}"
        f":{sha256_file(templates_path)}:{lock_sha256}",
    )
    if target_ids is None:
        targets = [target for target in config.targets if target.enabled]
    else:
        wanted = set(target_ids)
        targets = [target for target in config.targets if target.id in wanted]
        missing = wanted - {target.id for target in targets}
        if missing:
            raise GenerationError(f"unknown model targets: {sorted(missing)}")
    if not targets:
        raise GenerationError("no enabled model targets selected")

    results: list[GenerationResult] = []
    failures: list[GenerationFailure] = []
    needed = set(arms)
    if Arm.C in needed:
        needed.add(Arm.A)
    ordered_arms = [arm for arm in Arm if arm in needed]
    for target in targets:
        backend = backend_factory(target)
        for scenario in scenarios:
            code_by_arm: dict[Arm, str] = {}
            for arm in ordered_arms:
                output_dir = (
                    output_root / str(resolved_run_id) / target.id / arm.value / scenario.id
                )
                if skip_existing:
                    expected_parent = (
                        _arm_a_parent_digest(
                            output_root, resolved_run_id, target.id, scenario.id
                        )
                        if arm is Arm.C
                        else None
                    )
                    parent_a = code_by_arm.get(Arm.A) if arm is Arm.C else None
                    expected_prompt: PromptRender | None = None
                    if arm is not Arm.C or parent_a is not None:
                        expected_prompt = render_prompt(
                            scenario,
                            arm,
                            schema_context,
                            templates,
                            arm_a_code=parent_a,
                            output_contract=(
                                OUTPUT_CONTRACT
                                if target.provider == "nvidia"
                                else None
                            ),
                        )
                    existing = _load_existing(
                        output_dir,
                        run_id=resolved_run_id,
                        scenario_id=scenario.id,
                        arm=arm,
                        provider=target.provider,
                        model_id=target.model,
                        versions_lock_sha256=lock_sha256,
                        parent_artifact_sha256=expected_parent,
                        expected_prompt=expected_prompt,
                    )
                    if existing is not None:
                        manifest, code = existing
                        results.append(GenerationResult(manifest=manifest, skipped=True))
                        code_by_arm[arm] = code
                        continue
                parent_code = code_by_arm.get(Arm.A) if arm is Arm.C else None
                try:
                    render = render_prompt(
                        scenario,
                        arm,
                        schema_context,
                        templates,
                        arm_a_code=parent_code,
                        output_contract=OUTPUT_CONTRACT if target.provider == "nvidia" else None,
                    )
                    manifest, code = _generate_one(
                        scenario=scenario,
                        arm=arm,
                        render=render,
                        target=target,
                        backend=backend,
                        config=config,
                        output_dir=output_dir,
                        run_id=resolved_run_id,
                        git_commit=git_commit,
                        docker_image_digest=image_digest,
                        versions_lock_sha256=lock_sha256,
                        parent_code=parent_code,
                        sleep=sleep,
                    )
                except GenerationError as error:
                    if not continue_on_error:
                        raise
                    failures.append(
                        GenerationFailure(
                            target_id=target.id,
                            prompt_id=scenario.id,
                            arm=arm,
                            error=str(error),
                        )
                    )
                    continue
                results.append(GenerationResult(manifest=manifest))
                code_by_arm[arm] = code
    return GenerationRun(run_id=resolved_run_id, results=results, failures=failures)


def _parse_arms(value: str) -> list[Arm]:
    try:
        return [Arm[part.strip().upper()] for part in value.split(",")]
    except KeyError as error:
        raise argparse.ArgumentTypeError(f"invalid arm: {error.args[0]}") from error


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--templates", type=Path, default=DEFAULT_TEMPLATES)
    parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    parser.add_argument("--versions-lock", type=Path)
    parser.add_argument("--target", dest="target_ids", action="append")
    parser.add_argument("--prompt-id", dest="prompt_ids", action="append")
    parser.add_argument("--arms", type=_parse_arms, default=[Arm.A, Arm.B, Arm.C])
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--skip-existing", action="store_true")
    parser.add_argument(
        "--continue-on-error",
        action="store_true",
        help=(
            "record persistent per-artifact failures in the run summary instead "
            "of aborting; the process exits 1 when any artifact failed"
        ),
    )
    parser.add_argument("--run-id", type=uuid.UUID)
    args = parser.parse_args(argv)
    try:
        run = generate_runs(
            corpus_path=args.corpus,
            templates_path=args.templates,
            config_path=args.config,
            output_root=args.output_root,
            versions_lock_path=args.versions_lock,
            target_ids=args.target_ids,
            prompt_ids=args.prompt_ids,
            arms=args.arms,
            pilot=args.pilot,
            skip_existing=args.skip_existing,
            continue_on_error=args.continue_on_error,
            run_id=args.run_id,
        )
    except GenerationError as error:
        raise SystemExit(f"ERROR: {error}") from error
    except (OSError, yaml.YAMLError, ValidationError, KeyError, json.JSONDecodeError) as error:
        raise SystemExit(f"ERROR: unreadable generation input: {error}") from error
    print(json.dumps(run.summary(), indent=2, sort_keys=True))
    return 1 if run.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
