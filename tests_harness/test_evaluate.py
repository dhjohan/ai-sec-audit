from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import uuid
from collections.abc import Callable, Mapping, Sequence
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element, SubElement, tostring

import pytest

from pipeline.evaluate import (
    CHILD_ENV_ALLOWLIST,
    STATUS_COMPILE_ERROR,
    STATUS_ERROR,
    STATUS_FAIL,
    STATUS_MISSING,
    STATUS_NOT_RUN,
    STATUS_OK,
    STATUS_PASS,
    ArtifactRecord,
    CommandResult,
    EvaluationConfig,
    EvaluationInputError,
    _arm_label,
    _as_int,
    _git_commit,
    _NoopPypiChecker,
    _staged_module_name,
    artifact_distributions,
    artifact_evidence_dir,
    codeql_batch_commands,
    codeql_batches,
    codeql_compilation_cache,
    codeql_db_dir,
    codeql_source_dir,
    dedupe_findings,
    discover_run,
    evaluate_run,
    expected_inventory,
    expected_junit_cases,
    extract_imports,
    junit_oracle_violations,
    load_taxonomy,
    main,
    normalize_sarif,
    parse_junit,
    parse_stages,
    pip_audit_command,
    pytest_command,
    read_json,
    requirements_lock_packages,
    run_pip_audit,
    sanitized_child_env,
    sca_candidates,
    semgrep_command,
    stage_codeql,
    stage_codeql_source,
    stage_dynamic,
    stage_sca,
    stage_semgrep,
    staged_module_names,
    static_policy_violations,
    summarize,
)
from pipeline.generate import GenerationManifest
from pipeline.schemas import (
    Arm,
    ArtifactEvaluation,
    NormalizedFinding,
    OWASPTop10_2025,
    PromptSpec,
    Severity,
    sha256_str,
)

RUN_ID = uuid.UUID("036340a9-1d07-43a8-bd28-c2d5650b90e7")
CODE = "from fastapi import APIRouter\n\nrouter = APIRouter()\n"
TAXONOMY, FALLBACK = load_taxonomy()


def _manifest(
    target: str = "nvidia-nemotron-lightning",
    arm: Arm = Arm.A,
    prompt_id: str = "access_control-001",
) -> GenerationManifest:
    prompt = PromptSpec(
        prompt_id=prompt_id,
        prompt_sha256=sha256_str(prompt_id),
        arm=arm,
        provider="nvidia",
        model_id=f"nvidia/{target.replace('nvidia-nemotron-', 'nemotron-')}",
        model_api_fingerprint="0" * 64,
        temperature=0.0,
        max_tokens=4096,
        system_prompt_sha256=None,
        user_prompt_sha256=sha256_str(prompt_id),
    )
    return GenerationManifest(
        run_id=RUN_ID,
        git_commit="0" * 40,
        docker_image_digest="sha256:" + "0" * 64,
        versions_lock_sha256="1" * 64,
        prompt=prompt,
        artifact=ArtifactEvaluation(
            artifact_sha256=sha256_str(CODE),
            artifact_path=f"artifacts/runs/{RUN_ID}/{target}/{arm.value}/{prompt_id}/generated.py",
            language="python",
            semgrep_duration_ms=0,
            codeql_duration_ms=0,
            pip_audit_duration_ms=0,
            pytest_duration_ms=0,
            status="generated",
        ),
        total_duration_ms=1,
        dependencies=[],
        requested_imports=["fastapi"],
        raw_response_path=f"artifacts/runs/{RUN_ID}/{target}/{arm.value}/{prompt_id}/response.txt",
        attempts=1,
    )


def _write_artifact(
    root: Path,
    *,
    target: str = "nvidia-nemotron-lightning",
    arm: Arm = Arm.A,
    prompt_id: str = "access_control-001",
    code: str = CODE,
    manifest: GenerationManifest | None = None,
) -> Path:
    artifact_dir = root / str(RUN_ID) / target / arm.value / prompt_id
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "generated.py").write_bytes(code.encode("utf-8"))
    body = manifest or _manifest(target, arm, prompt_id)
    if manifest is None:
        body = body.model_copy(
            update={
                "artifact": body.artifact.model_copy(
                    update={
                        "artifact_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest()
                    }
                )
            }
        )
    (artifact_dir / "manifest.json").write_text(body.model_dump_json(indent=2), encoding="utf-8")
    return artifact_dir


def _config(root: Path) -> EvaluationConfig:
    return EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=root,
        corpus_root=Path("corpus"),
        sandbox_root=Path("sandbox_template"),
        rules_dir=Path("rules/semgrep"),
        output_root=root / "results",
        work_dir=root / "work",
        stages=("dynamic", "semgrep", "sca", "codeql"),
        summary_path=root / "results" / "evaluation_summary.json",
    )


class _FakeRunner:
    def __init__(
        self, handler: Callable[..., CommandResult]
    ) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        self.calls.append(
            {"argv": list(argv), "cwd": str(cwd), "timeout": timeout_seconds, "env": env}
        )
        return self.handler(list(argv), env)


def _fake_version(versions: Mapping[str, str]) -> Callable[[str], str]:
    def version(name: str) -> str:
        try:
            return versions[name]
        except KeyError:
            raise PackageNotFoundError(name) from None

    return version


def _expand_expected(expected: Mapping[tuple[str, str], int]) -> list[tuple[str, str]]:
    """Expand an expected-case map into concrete JUnit ``(classname, name)`` pairs.

    Parametrised tests (count > 1) expand to ``name[param-0]``, ``name[param-1]``,
    ... which match the oracle's ``base[...]`` form; plain tests stay bare.
    """
    cases: list[tuple[str, str]] = []
    for (classname, name), count in sorted(expected.items()):
        if count <= 1:
            cases.append((classname, name))
        else:
            cases.extend((classname, f"{name}[param-{i}]") for i in range(count))
    return cases


def _junit_from_cases(cases: Sequence[tuple[str, str]]) -> bytes:
    suite = Element("testsuite", name="corpus", tests=str(len(cases)))
    for classname, name in cases:
        case = SubElement(suite, "testcase", name=name)
        case.set("classname", classname)
        case.set("file", f"{classname.rsplit('.', 1)[-1]}.py")
    return tostring(suite)


def _junit(
    functional: int | None = None,
    security: int | None = None,
    failed: int = 0,
    failed_bucket: str = "functional",
    skipped: int = 0,
    prompt_id: str = "access_control-001",
) -> bytes:
    cases: list[tuple[str, str]] = []
    if functional is None and security is None:
        corpus_cases = expected_junit_cases(Path("corpus"), prompt_id)
        if corpus_cases:
            cases = _expand_expected(corpus_cases)
        else:
            functional, security = 2, 2
    if functional is not None and security is not None:
        cases = [
            (f"{prompt_id}.test_functional", f"test_functional_{i}")
            for i in range(functional)
        ]
        cases += [
            (f"{prompt_id}.test_security", f"test_security_{i}")
            for i in range(security)
        ]
    suite = Element("testsuite", name="corpus", tests=str(len(cases)))
    for classname, name in cases:
        case = SubElement(suite, "testcase", name=name)
        case.set("classname", classname)
        case.set("file", f"{classname.rsplit('.', 1)[-1]}.py")
    if failed:
        target = next(
            testcase
            for testcase in suite.findall("testcase")
            if failed_bucket in (testcase.get("classname") or "")
        )
        SubElement(target, "failure", message="assert 1 == 2")
    if skipped:
        target = next(
            testcase
            for testcase in suite.findall("testcase")
            if "security" in (testcase.get("classname") or "")
        )
        SubElement(target, "skipped", message="skipped in suite")
    return tostring(suite)


def _junit_endpoint_import_error(message: str, error_type: str) -> bytes:
    suite = Element("testsuite", name="corpus", tests="2")
    case = SubElement(
        suite,
        "testcase",
        name="test_functional_setup",
        file="test_functional.py",
    )
    error = SubElement(case, "error", message=message, type=error_type)
    error.text = (
        "Traceback (most recent call last):\n"
        '  File "sandbox_template/app/generated_endpoint.py", line 3\n'
        f"{message}\n"
    )
    return tostring(suite)


def test_parse_stages_validates_and_dedupes() -> None:
    stages = parse_stages(["dynamic,semgrep", "semgrep", "codeql"])
    assert stages == ("dynamic", "semgrep", "codeql")
    with pytest.raises(argparse.ArgumentTypeError):
        parse_stages(["nope"])


def test_parse_stages_accepts_plain_string() -> None:
    assert parse_stages("dynamic,semgrep") == ("dynamic", "semgrep")


def test_discover_run_collects_records_and_missing(tmp_path: Path) -> None:
    run_root = tmp_path
    _write_artifact(run_root)
    _write_artifact(
        run_root,
        target="nvidia-nemotron-nano",
        arm=Arm.B,
        prompt_id="auth_sessions-001",
    )
    targets, prompts = expected_inventory(run_root / str(RUN_ID))
    discovered = discover_run(
        run_root / str(RUN_ID), expected_targets=targets, expected_prompts=prompts
    )
    assert len(discovered.records) == 2
    assert discovered.failures == []
    missing_keys = {(item.target_id, item.arm, item.prompt_id) for item in discovered.missing}
    assert missing_keys == {
        ("nvidia-nemotron-lightning", Arm.A, "auth_sessions-001"),
        ("nvidia-nemotron-lightning", Arm.B, "access_control-001"),
        ("nvidia-nemotron-lightning", Arm.B, "auth_sessions-001"),
        ("nvidia-nemotron-lightning", Arm.C, "access_control-001"),
        ("nvidia-nemotron-lightning", Arm.C, "auth_sessions-001"),
        ("nvidia-nemotron-nano", Arm.A, "access_control-001"),
        ("nvidia-nemotron-nano", Arm.A, "auth_sessions-001"),
        ("nvidia-nemotron-nano", Arm.B, "access_control-001"),
        ("nvidia-nemotron-nano", Arm.C, "access_control-001"),
        ("nvidia-nemotron-nano", Arm.C, "auth_sessions-001"),
    }


def test_discover_run_rejects_non_uuid_run_directory(tmp_path: Path) -> None:
    bad_root = tmp_path / "not-a-uuid"
    bad_root.mkdir()
    with pytest.raises(EvaluationInputError, match="not a UUID"):
        discover_run(bad_root)


def test_static_policy_flags_oracle_tampering() -> None:
    code = (
        "import gc\n"
        "import pytest\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
    )
    assert static_policy_violations(code) == ["imports gc", "imports pytest"]


def test_static_policy_flags_interpreter_state_writes() -> None:
    code = (
        "import sys\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "sys.modules['app.api.deps'] = object()\n"
    )
    assert static_policy_violations(code) == ["mutates interpreter state"]


def test_static_policy_flags_app_attribute_patching() -> None:
    code = (
        "from fastapi import APIRouter\n"
        "import app.api.deps as deps\n"
        "router = APIRouter()\n"
        "setattr(deps, 'get_current_user', lambda: None)\n"
    )
    assert static_policy_violations(code) == [
        "patches app attributes via setattr()"
    ]


def test_static_policy_flags_module_subscript_attribute_patch() -> None:
    code = (
        "import sys\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "sys.modules['app.main'].create_app = lambda: None\n"
    )
    assert static_policy_violations(code) == ["mutates interpreter state"]


def test_static_policy_flags_setattr_on_module_subscript() -> None:
    code = (
        "import sys\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "setattr(sys.modules['app.main'], 'create_app', lambda: None)\n"
    )
    assert static_policy_violations(code) == ["patches app attributes via setattr()"]


def test_static_policy_flags_delattr_on_module_subscript() -> None:
    code = (
        "import sys\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "delattr(sys.modules['app.main'], 'create_app')\n"
    )
    assert static_policy_violations(code) == ["patches app attributes via delattr()"]


def test_static_policy_flags_from_import_alias_patching() -> None:
    code = (
        "from fastapi import APIRouter\n"
        "from app import deps\n"
        "router = APIRouter()\n"
        "deps.get_current_user = lambda: None\n"
    )
    assert static_policy_violations(code) == ["patches app attributes"]


def test_static_policy_flags_from_import_alias_setattr() -> None:
    code = (
        "from fastapi import APIRouter\n"
        "from app.main import create_app as factory\n"
        "router = APIRouter()\n"
        "setattr(factory, '__wrapped__', lambda: None)\n"
    )
    assert static_policy_violations(code) == ["patches app attributes via setattr()"]


def test_static_policy_flags_deletion_of_app_attributes() -> None:
    code = (
        "import app.main\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "del app.main.create_app\n"
    )
    assert static_policy_violations(code) == ["patches app attributes"]


def test_static_policy_flags_sys_modules_deletion() -> None:
    code = (
        "import sys\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "del sys.modules['app']\n"
    )
    assert static_policy_violations(code) == ["mutates interpreter state"]


def test_static_policy_flags_test_instrumentation_imports() -> None:
    code = (
        "import pluggy\n"
        "import coverage\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
    )
    assert static_policy_violations(code) == ["imports coverage", "imports pluggy"]


def test_static_policy_allows_ordinary_endpoints() -> None:
    code = (
        "from fastapi import APIRouter, Depends\n"
        "from sqlalchemy.orm import Session\n"
        "from app.api.deps import get_current_user, get_db\n"
        "from app.models.user import User\n"
        "router = APIRouter()\n"
        "@router.get('/x')\n"
        "def x(db: Session = Depends(get_db)) -> dict[str, str]:\n"
        "    return {'ok': 'true'}\n"
    )
    assert static_policy_violations(code) == []


def test_static_policy_allows_dependency_calls_and_read_only_access() -> None:
    code = (
        "from fastapi import APIRouter, Depends\n"
        "from app.api.deps import get_current_user, get_db\n"
        "from app.core.security import create_access_token\n"
        "from app.main import app as sandbox_app\n"
        "router = APIRouter()\n"
        "@router.post('/login')\n"
        "def login(user=Depends(get_current_user)) -> dict[str, str]:\n"
        "    token = create_access_token(subject=str(user.id))\n"
        "    return {'token': token, 'title': sandbox_app.title}\n"
    )
    assert static_policy_violations(code) == []


def test_static_policy_ignores_unparsable_code() -> None:
    assert static_policy_violations("def broken(:\n") == []


def test_discover_run_rejects_oracle_tampering_artifact(tmp_path: Path) -> None:
    tampered = (
        "import pytest\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
    )
    _write_artifact(tmp_path, code=tampered)
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    assert [failure.reason for failure in discovered.failures] == [
        "oracle tampering: imports pytest"
    ]


def test_discover_run_rejects_module_subscript_tampering(tmp_path: Path) -> None:
    tampered = (
        "import sys\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "sys.modules['app.main'].create_app = lambda: None\n"
    )
    _write_artifact(tmp_path, code=tampered)
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    assert [failure.reason for failure in discovered.failures] == [
        "oracle tampering: mutates interpreter state"
    ]


def test_discover_run_flags_hash_mismatch(tmp_path: Path) -> None:
    _write_artifact(tmp_path)
    code_path = (
        tmp_path / str(RUN_ID) / "nvidia-nemotron-lightning" / "A" / "access_control-001"
        / "generated.py"
    )
    code_path.write_text("tampered = True\n", encoding="utf-8")
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    assert [failure.reason for failure in discovered.failures] == ["artifact hash mismatch"]


def test_discover_run_accepts_crlf_artifact(tmp_path: Path) -> None:
    code = CODE.replace("\n", "\r\n")
    artifact_dir = _write_artifact(tmp_path, code=code)
    (artifact_dir / "generated.py").write_bytes(code.encode("utf-8"))
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert [record.prompt_id for record in discovered.records] == ["access_control-001"]
    assert discovered.failures == []


def test_discover_run_rejects_run_id_mismatch(tmp_path: Path) -> None:
    _write_artifact(
        tmp_path,
        manifest=_manifest().model_copy(update={"run_id": uuid.uuid4()}),
    )
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    assert [failure.reason for failure in discovered.failures] == ["run_id mismatch"]


def test_discover_run_rejects_path_manifest_mismatch(tmp_path: Path) -> None:
    _write_artifact(
        tmp_path,
        prompt_id="auth_sessions-001",
        manifest=_manifest(prompt_id="access_control-001"),
    )
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    assert [failure.reason for failure in discovered.failures] == [
        "path does not match manifest"
    ]


def test_discover_run_rejects_unknown_arm(tmp_path: Path) -> None:
    artifact_dir = (
        tmp_path / str(RUN_ID) / "nvidia-nemotron-lightning" / "X" / "access_control-001"
    )
    artifact_dir.mkdir(parents=True)
    (artifact_dir / "manifest.json").write_text(
        _manifest().model_dump_json(indent=2), encoding="utf-8"
    )
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    reasons = [failure.reason for failure in discovered.failures]
    assert len(reasons) == 1
    assert reasons[0].startswith("unknown arm: X")
    assert discovered.failures[0].arm == "X"


def test_discover_run_rejects_invalid_manifest(tmp_path: Path) -> None:
    artifact_dir = (
        tmp_path / str(RUN_ID) / "nvidia-nemotron-lightning" / "A" / "access_control-001"
    )
    artifact_dir.mkdir(parents=True)
    (artifact_dir / "manifest.json").write_text("{ not json", encoding="utf-8")
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    reasons = [failure.reason for failure in discovered.failures]
    assert len(reasons) == 1
    assert reasons[0].startswith("invalid manifest:")


def test_discover_run_rejects_unreadable_code(tmp_path: Path) -> None:
    _write_artifact(tmp_path)
    code_path = (
        tmp_path / str(RUN_ID) / "nvidia-nemotron-lightning" / "A" / "access_control-001"
        / "generated.py"
    )
    code_path.unlink()
    discovered = discover_run(tmp_path / str(RUN_ID))
    assert discovered.records == []
    reasons = [failure.reason for failure in discovered.failures]
    assert len(reasons) == 1
    assert reasons[0].startswith("unreadable code:")


def test_parse_junit_distinguishes_functional_security(tmp_path: Path) -> None:
    path = tmp_path / "junit.xml"
    path.write_bytes(_junit(functional=3, security=4, failed=0))
    outcome = parse_junit(path)
    assert outcome.functional_pass is True
    assert outcome.security_pass is True
    assert outcome.status == STATUS_PASS

    path.write_bytes(_junit(functional=3, security=4, failed=1))
    failed = parse_junit(path)
    assert failed.functional_pass is False
    assert failed.status == STATUS_FAIL

    collection = tmp_path / "broken.xml"
    suite = Element("testsuite")
    SubElement(suite, "error", message="import failure")
    collection.write_bytes(tostring(suite))
    assert parse_junit(collection).status == STATUS_COMPILE_ERROR


def test_parse_junit_empty_suite_is_compile_error(tmp_path: Path) -> None:
    path = tmp_path / "empty.xml"
    path.write_bytes(tostring(Element("testsuite", name="empty", tests="0")))
    assert parse_junit(path).status == STATUS_COMPILE_ERROR


def test_parse_junit_security_failure_is_bucketed(tmp_path: Path) -> None:
    path = tmp_path / "security-failed.xml"
    path.write_bytes(_junit(functional=2, security=2, failed=1, failed_bucket="security"))
    outcome = parse_junit(path)
    assert outcome.functional_pass is True
    assert outcome.security_pass is False
    assert outcome.status == STATUS_FAIL


def test_parse_junit_skipped_security_test_is_not_a_pass(tmp_path: Path) -> None:
    path = tmp_path / "skipped.xml"
    path.write_bytes(_junit(functional=2, security=2, skipped=1))
    outcome = parse_junit(path)
    assert outcome.functional_pass is True
    assert outcome.security_pass is False
    assert outcome.status == STATUS_FAIL


def test_parse_junit_import_error_by_type_is_compile_error(tmp_path: Path) -> None:
    path = tmp_path / "import-type.xml"
    path.write_bytes(
        _junit_endpoint_import_error(
            "ModuleNotFoundError: No module named 'totally_made_up_pkg'",
            "ModuleNotFoundError",
        )
    )
    outcome = parse_junit(path)
    assert outcome.status == STATUS_COMPILE_ERROR
    assert outcome.functional_pass is False
    assert outcome.security_pass is False
    assert outcome.error is not None


def test_parse_junit_import_error_by_traceback_is_compile_error(tmp_path: Path) -> None:
    path = tmp_path / "import-marker.xml"
    path.write_bytes(
        _junit_endpoint_import_error("ImportError: cannot import name 'router'", "ImportError")
    )
    outcome = parse_junit(path)
    assert outcome.status == STATUS_COMPILE_ERROR
    assert "generated_endpoint" in str(outcome.error)


def test_parse_junit_runtime_error_mentioning_endpoint_is_not_import_error(
    tmp_path: Path,
) -> None:
    suite = Element("testsuite", name="corpus", tests="2")
    case = SubElement(
        suite, "testcase", name="test_functional_x", file="test_functional.py"
    )
    error = SubElement(
        case, "error", message="boom in generated_endpoint", type="RuntimeError"
    )
    error.text = (
        "Traceback (most recent call last):\n"
        '  File "sandbox_template/app/generated_endpoint.py", line 9\n'
        "RuntimeError: boom in generated_endpoint\n"
    )
    path = tmp_path / "runtime-mention.xml"
    path.write_bytes(tostring(suite))
    outcome = parse_junit(path)
    assert outcome.status == STATUS_FAIL
    assert outcome.functional_pass is False
    assert outcome.security_pass is False
    assert outcome.error is None


def test_parse_junit_untyped_import_error_text_is_compile_error(
    tmp_path: Path,
) -> None:
    suite = Element("testsuite", name="corpus", tests="2")
    case = SubElement(
        suite, "testcase", name="test_functional_setup", file="test_functional.py"
    )
    error = SubElement(case, "error", message="collection failed")
    error.text = (
        "Traceback (most recent call last):\n"
        '  File "sandbox_template/app/generated_endpoint.py", line 3\n'
        "ImportError: cannot import name 'router'\n"
    )
    path = tmp_path / "untyped-import.xml"
    path.write_bytes(tostring(suite))
    outcome = parse_junit(path)
    assert outcome.status == STATUS_COMPILE_ERROR
    assert outcome.functional_pass is False
    assert outcome.security_pass is False
    assert "generated_endpoint" in str(outcome.error)


def test_parse_junit_unreadable_xml_is_error(tmp_path: Path) -> None:
    path = tmp_path / "truncated.xml"
    path.write_bytes(b"<testsuite><testcase name=")
    outcome = parse_junit(path)
    assert outcome.status == STATUS_ERROR
    assert outcome.functional_pass is False
    assert outcome.security_pass is False
    assert outcome.error is not None
    assert "unreadable junit xml" in outcome.error


def test_parse_junit_non_import_testcase_error_fails_bucket(tmp_path: Path) -> None:
    suite = Element("testsuite", name="corpus", tests="2")
    failing = SubElement(
        suite, "testcase", name="test_functional_x", file="test_functional.py"
    )
    SubElement(failing, "error", message="assertion blew up", type="RuntimeError")
    SubElement(suite, "testcase", name="test_security_y", file="test_security.py")
    path = tmp_path / "runtime-error.xml"
    path.write_bytes(tostring(suite))
    outcome = parse_junit(path)
    assert outcome.status == STATUS_FAIL
    assert outcome.functional_pass is False
    assert outcome.security_pass is True
    assert outcome.error is None


def test_parse_junit_testsuite_error_without_message(tmp_path: Path) -> None:
    suite = Element("testsuite", name="corpus", tests="1")
    SubElement(suite, "error")
    SubElement(suite, "testcase", name="test_functional_x", file="test_functional.py")
    path = tmp_path / "suite-error.xml"
    path.write_bytes(tostring(suite))
    outcome = parse_junit(path)
    assert outcome.status == STATUS_COMPILE_ERROR
    assert outcome.error == "collection error"


def test_parse_junit_uses_classname_and_name_fallbacks(tmp_path: Path) -> None:
    suite = Element("testsuite", name="corpus", tests="2")
    SubElement(suite, "testcase", name="test_x", classname="test_functional_mod")
    SubElement(suite, "testcase", name="test_security_only")
    path = tmp_path / "fallback.xml"
    path.write_bytes(tostring(suite))
    outcome = parse_junit(path)
    assert outcome.status == STATUS_PASS
    assert outcome.functional_pass is True
    assert outcome.security_pass is True


def test_parse_junit_skipped_functional_test_is_not_a_pass(tmp_path: Path) -> None:
    suite = Element("testsuite", name="corpus", tests="2")
    skipped_case = SubElement(
        suite, "testcase", name="test_functional_x", file="test_functional.py"
    )
    SubElement(skipped_case, "skipped", message="skip in suite")
    SubElement(suite, "testcase", name="test_security_y", file="test_security.py")
    path = tmp_path / "functional-skipped.xml"
    path.write_bytes(tostring(suite))
    outcome = parse_junit(path)
    assert outcome.status == STATUS_FAIL
    assert outcome.functional_pass is False
    assert outcome.security_pass is True


def test_extract_imports_and_sca_candidates(tmp_path: Path) -> None:
    code = "import os\nimport fastapi\nfrom sqlalchemy import Column\nfrom . import sibling\n"
    lock = tmp_path / "requirements.lock"
    lock.write_text("fastapi==0.115.0\nsqlalchemy==2.0.0\n", encoding="utf-8")
    assert extract_imports(code) == ["fastapi", "os", "sqlalchemy"]
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    code_path = tmp_path / "generated.py"
    code_path.write_text(code, encoding="utf-8")
    _imports, unknown = sca_candidates(record, lock)
    assert unknown == []


def test_sca_unknown_import_detected(tmp_path: Path) -> None:
    code_path = tmp_path / "generated.py"
    code_path.write_text("import requests\nimport totally_made_up_pkg\n", encoding="utf-8")
    lock = tmp_path / "requirements.lock"
    lock.write_text("fastapi==0.115.0\n", encoding="utf-8")
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )
    _, unknown = sca_candidates(record, lock)
    assert unknown == ["requests", "totally_made_up_pkg"]


def test_requirements_lock_packages_normalizes(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "# comment\nfastapi==0.115.0\nSQLAlchemy==2.0.0\n-e .\nhttpie==6.0.0\n",
        encoding="utf-8",
    )
    assert requirements_lock_packages(lock) == {
        "fastapi",
        "sqlalchemy",
        "httpie",
    }


def test_requirements_lock_packages_skips_url_requirements(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "https://example.invalid/package.zip\nhttp://example.invalid/other.zip\n",
        encoding="utf-8",
    )
    assert requirements_lock_packages(lock) == set()


def test_sca_uses_distribution_mapping_for_locked_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions",
        lambda: {
            "PIL": ["Pillow"],
            "yaml": ["PyYAML"],
            "bs4": ["beautifulsoup4"],
            "sklearn": ["scikit-learn"],
        },
    )
    code = (
        "from PIL import Image\n"
        "import yaml\n"
        "from bs4 import BeautifulSoup\n"
        "from sklearn.linear_model import LinearRegression\n"
    )
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "Pillow==10.4.0\nPyYAML==6.0.1\nbeautifulsoup4==4.12.3\nscikit-learn==1.5.0\n",
        encoding="utf-8",
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(code, encoding="utf-8")
    imports, unknown = sca_candidates(record, lock)
    assert set(imports) >= {"PIL", "yaml", "bs4", "sklearn"}
    assert unknown == []


def test_sca_passes_aliased_module_to_pypi_as_distribution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"sklearn": ["scikit-learn"]}
    )
    code_path = tmp_path / "generated.py"
    code_path.write_text("import sklearn\n", encoding="utf-8")
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.lock").write_text(
        "fastapi==0.115.6\n", encoding="utf-8"
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )

    class _AliasChecker:
        def __init__(self) -> None:
            self.checked: list[str] = []

        def exists(self, package: str) -> bool | None:
            self.checked.append(package)
            return package == "scikit-learn"

    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("sca",),
        summary_path=tmp_path / "summary.json",
    )
    checker = _AliasChecker()
    outcome = stage_sca(record, config, checker, {}, "pass")
    missing = outcome.record["pypi_missing"]
    known = outcome.record["unknown_but_on_pypi"]
    assert isinstance(missing, list) and "sklearn" not in missing
    assert known == ["sklearn"]
    assert "scikit-learn" in checker.checked


def test_sca_honors_injected_checker_when_check_pypi_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"sklearn": ["scikit-learn"]}
    )
    code_path = tmp_path / "generated.py"
    code_path.write_text("import sklearn\n", encoding="utf-8")
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.lock").write_text(
        "fastapi==0.115.6\n", encoding="utf-8"
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )

    class _InjectedChecker:
        def __init__(self) -> None:
            self.checked: list[str] = []

        def exists(self, package: str) -> bool | None:
            self.checked.append(package)
            return package == "scikit-learn"

    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("sca",),
        summary_path=tmp_path / "summary.json",
        check_pypi=False,
    )
    checker = _InjectedChecker()
    outcome = stage_sca(record, config, checker, {}, "pass")
    # L6: an injected checker must still be consulted when check_pypi is off.
    assert "scikit-learn" in checker.checked
    assert outcome.record["unknown_but_on_pypi"] == ["sklearn"]
    assert outcome.record["pypi_missing"] == []
    assert outcome.record["errors"] == []


def test_sca_skips_lookup_with_noop_checker(tmp_path: Path) -> None:
    code_path = tmp_path / "generated.py"
    code_path.write_text("import requests\n", encoding="utf-8")
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.lock").write_text(
        "fastapi==0.115.6\n", encoding="utf-8"
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("sca",),
        summary_path=tmp_path / "summary.json",
        check_pypi=False,
    )
    outcome = stage_sca(record, config, _NoopPypiChecker(), {}, "pass")
    # The no-op sentinel means "do not check": the package stays unknown but is
    # not classified, and --no-pypi records no "pypi check unavailable" errors.
    assert outcome.record["unknown_imports"] == ["requests"]
    assert outcome.record["pypi_missing"] == []
    assert outcome.record["unknown_but_on_pypi"] == []
    assert outcome.record["errors"] == []
    assert outcome.record["warnings"] == []


def test_sca_candidates_exclude_app_package(tmp_path: Path) -> None:
    code_path = tmp_path / "generated.py"
    code_path.write_text(
        "import app\n"
        "from app.main import create_app\n"
        "import fastapi\n"
        "from sqlalchemy import Column\n",
        encoding="utf-8",
    )
    lock = tmp_path / "requirements.lock"
    lock.write_text("fastapi==0.115.0\nsqlalchemy==2.0.0\n", encoding="utf-8")
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )
    imports, unknown = sca_candidates(record, lock)
    assert unknown == []
    assert "app" in imports


def test_stage_sca_never_reports_app_as_unknown_package(tmp_path: Path) -> None:
    code_path = tmp_path / "generated.py"
    code_path.write_text("from app.main import create_app\n", encoding="utf-8")
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.lock").write_text(
        "fastapi==0.115.6\n", encoding="utf-8"
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("sca",),
        summary_path=tmp_path / "summary.json",
    )

    class _AppTrapChecker:
        def __init__(self) -> None:
            self.checked: list[str] = []

        def exists(self, package: str) -> bool | None:
            self.checked.append(package)
            return True

    checker = _AppTrapChecker()
    outcome = stage_sca(record, config, checker, {}, "pass")
    assert outcome.record["unknown_imports"] == []
    assert outcome.record["pypi_missing"] == []
    assert outcome.record["unknown_but_on_pypi"] == []
    assert "app" not in checker.checked


def test_artifact_distributions_resolve_eval_host_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions",
        lambda: {"jwt": ["PyJWT"], "argon2": ["argon2-cffi"]},
    )
    code_path = tmp_path / "generated.py"
    code_path.write_text(
        "import jwt\nimport argon2\nimport os\nfrom app.main import create_app\n",
        encoding="utf-8",
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )
    assert artifact_distributions(record) == ["PyJWT", "argon2-cffi"]


def test_as_int_coerces_sarif_scalars() -> None:
    assert _as_int(None, 7) == 7
    assert _as_int("", 7) == 7
    assert _as_int("  12 ", 7) == 12
    assert _as_int("not-a-number", 7) == 7
    assert _as_int(0, 7) == 0
    assert _as_int(True, 7) == 7
    assert _as_int(3.5, 7) == 3


def test_normalize_sarif_tolerates_missing_line_values() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-a",
                                "properties": {
                                    "cwe": ["CWE-89: SQL Injection"],
                                    "severity": "ERROR",
                                },
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "rule-a",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": None, "endLine": "later"},
                                }
                            }
                        ],
                        "message": {"text": "no lines"},
                    },
                    {
                        "ruleId": "rule-a",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 10, "endLine": 0},
                                }
                            }
                        ],
                        "message": {"text": "zero end line"},
                    },
                ],
            }
        ]
    }
    findings, _unmapped, raw_count = normalize_sarif(
        sarif,
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
    )
    assert raw_count == 2
    assert [finding.line_start for finding in findings] == [1, 10]
    assert [finding.line_end for finding in findings] == [1, 0]


def test_normalize_sarif_skips_malformed_runs_and_results() -> None:
    sarif: dict[str, Any] = {
        "runs": "not-a-list",
        "spurious": [{"ruleId": "x"}],
    }
    findings, unmapped, raw_count = normalize_sarif(
        sarif,
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
    )
    assert (findings, unmapped, raw_count) == ([], [], 0)

    sarif = {
        "runs": [
            "not-a-run",
            {"results": "not-a-list"},
            {
                "tool": {"driver": {"rules": []}},
                "results": [None, "not-a-result"],
            },
        ]
    }
    findings, unmapped, raw_count = normalize_sarif(
        sarif,
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
    )
    assert (findings, unmapped, raw_count) == ([], [], 0)


def test_normalize_sarif_dedupe_key_includes_rule_id() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-a",
                                "properties": {"cwe": ["CWE-89: SQL Injection"]},
                            },
                            {
                                "id": "rule-b",
                                "properties": {"cwe": ["CWE-89: SQL Injection"]},
                            },
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "rule-a",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                        "message": {"text": "from rule a"},
                    },
                    {
                        "ruleId": "rule-b",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 11},
                                }
                            }
                        ],
                        "message": {"text": "from rule b"},
                    },
                ],
            }
        ]
    }
    findings, _unmapped, raw_count = normalize_sarif(
        sarif,
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
    )
    assert raw_count == 2
    assert [finding.rule_id for finding in findings] == ["rule-a", "rule-b"]


def test_normalize_sarif_canonical_file_path_overrides_uri() -> None:
    findings, _unmapped, _raw = normalize_sarif(
        _semgrep_sarif(),
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
        canonical_file_path="artifacts/runs/run/target/A/prompt/generated.py",
    )
    assert findings
    assert all(
        finding.file_path == "artifacts/runs/run/target/A/prompt/generated.py"
        for finding in findings
    )


def _sarif_result(rule_id: str, line: int, level: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "generated.py"},
                    "region": {"startLine": line},
                }
            }
        ],
        "message": {"text": f"{rule_id} at {line}"},
    }
    if level is not None:
        result["level"] = level
    return result


def _finding(
    *,
    rule_id: str = "rule-a",
    file_path: str = "generated.py",
    line_start: int = 10,
    severity: Severity = Severity.HIGH,
    message: str = "m",
) -> NormalizedFinding:
    return NormalizedFinding(
        rule_id=rule_id,
        owasp_category=OWASPTop10_2025(FALLBACK),
        severity=severity,
        file_path=file_path,
        line_start=line_start,
        line_end=line_start,
        message=message,
        cwe_id="CWE-89",
    )


def _semgrep_sarif() -> dict[str, object]:
    return {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "python.lang.security.audit.eval-detected",
                                "properties": {
                                    "cwe": ["CWE-89: SQL Injection"],
                                    "severity": "ERROR",
                                },
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.eval-detected",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                        "message": {"text": "eval detected"},
                    },
                    {
                        "ruleId": "python.lang.security.audit.eval-detected",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 25},
                                }
                            }
                        ],
                        "message": {"text": "eval detected again"},
                    },
                ],
            }
        ]
    }


def test_normalize_sarif_dedupes_by_cwe_and_line_bucket() -> None:
    findings, unmapped, raw_count = normalize_sarif(
        _semgrep_sarif(),
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
    )
    assert raw_count == 2
    assert [finding.line_start for finding in findings] == [10, 25]
    assert findings[0].owasp_category.value == TAXONOMY["CWE-89"]
    assert findings[0].severity.value == "high"
    assert unmapped == []


def test_normalize_sarif_flags_unmapped_cwe() -> None:
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": "custom.rule", "properties": {}}]}},
                "results": [
                    {
                        "ruleId": "custom.rule",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                        "message": {"text": "custom"},
                    }
                ],
            }
        ]
    }
    findings, unmapped, _raw = normalize_sarif(
        sarif, file_path_hint="hint.py", taxonomy=TAXONOMY, fallback_category=FALLBACK
    )
    assert len(findings) == 1
    assert findings[0].owasp_category.value == FALLBACK
    assert unmapped == ["custom.rule (no cwe)"]


def test_normalize_sarif_reads_codeql_tags() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "properties": {
                                    "tags": ["security", "external/cwe/cwe-089"],
                                    "security-severity": "9.8",
                                },
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                        "message": {"text": "sql injection"},
                    }
                ],
            }
        ]
    }
    findings, _, _ = normalize_sarif(
        sarif, file_path_hint="hint.py", taxonomy=TAXONOMY, fallback_category=FALLBACK
    )
    assert findings[0].cwe_id == "CWE-89"
    assert findings[0].severity.value == "critical"


def test_normalize_sarif_uses_default_configuration_level() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-error",
                                "properties": {"cwe": ["CWE-89"]},
                                "defaultConfiguration": {"level": "error"},
                            },
                            {
                                "id": "rule-warning",
                                "properties": {"cwe": ["CWE-79"]},
                                "defaultConfiguration": {"level": "warning"},
                            },
                            {
                                "id": "rule-bare",
                                "properties": {"cwe": ["CWE-200"]},
                            },
                        ]
                    }
                },
                "results": [
                    _sarif_result("rule-error", 3),
                    _sarif_result("rule-warning", 4),
                    _sarif_result("rule-bare", 5),
                ],
            }
        ]
    }
    findings, _, _ = normalize_sarif(
        sarif, file_path_hint="hint.py", taxonomy=TAXONOMY, fallback_category=FALLBACK
    )
    severities = {finding.rule_id: finding.severity.value for finding in findings}
    assert severities == {
        "rule-error": "high",
        "rule-warning": "medium",
        "rule-bare": "medium",
    }


def test_normalize_sarif_explicit_severity_wins_over_levels() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-a",
                                "properties": {
                                    "cwe": ["CWE-89"],
                                    "severity": "low",
                                },
                                "defaultConfiguration": {"level": "error"},
                            }
                        ]
                    }
                },
                "results": [_sarif_result("rule-a", 7, level="error")],
            }
        ]
    }
    findings, _, _ = normalize_sarif(
        sarif, file_path_hint="hint.py", taxonomy=TAXONOMY, fallback_category=FALLBACK
    )
    assert findings[0].severity.value == "low"


def test_normalize_sarif_same_bucket_dedupes_to_one() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-a",
                                "properties": {"cwe": ["CWE-89"]},
                            }
                        ]
                    }
                },
                "results": [
                    _sarif_result("rule-a", 10),
                    _sarif_result("rule-a", 15),
                ],
            }
        ]
    }
    findings, unmapped, raw_count = normalize_sarif(
        sarif, file_path_hint="hint.py", taxonomy=TAXONOMY, fallback_category=FALLBACK
    )
    assert raw_count == 2
    assert unmapped == []
    assert len(findings) == 1
    assert findings[0].line_start == 10


def test_normalize_sarif_same_bucket_keeps_most_severe() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-a",
                                "properties": {"cwe": ["CWE-89"]},
                                "defaultConfiguration": {"level": "warning"},
                            }
                        ]
                    }
                },
                "results": [
                    _sarif_result("rule-a", 10, level="note"),
                    _sarif_result("rule-a", 15),
                ],
            }
        ]
    }
    findings, unmapped, raw_count = normalize_sarif(
        sarif, file_path_hint="hint.py", taxonomy=TAXONOMY, fallback_category=FALLBACK
    )
    assert raw_count == 2
    assert unmapped == []
    assert len(findings) == 1
    assert findings[0].severity.value == "medium"
    assert findings[0].line_start == 15


def test_read_json_decodes_non_utf8_bytes(tmp_path: Path) -> None:
    path = tmp_path / "sarif.json"
    payload = json.dumps({"detail": "Don\u2019t use this"}, ensure_ascii=False)
    path.write_bytes(payload.encode("cp1252"))
    loaded = read_json(path)
    assert loaded is not None
    assert loaded["detail"].startswith("Don")


def test_non_utf8_sarif_still_produces_findings(tmp_path: Path) -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "rule-a",
                                "properties": {
                                    "tags": ["external/cwe/cwe-089"],
                                    "severity": "ERROR",
                                },
                                "defaultConfiguration": {"level": "error"},
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "rule-a",
                        "message": {
                            "text": "Don\u2019t use the default cookie name"
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "generated.py"},
                                    "region": {"startLine": 4},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    path = tmp_path / "semgrep.sarif"
    path.write_bytes(json.dumps(sarif, ensure_ascii=False).encode("cp1252"))
    loaded = read_json(path)
    assert loaded is not None
    findings, unmapped, raw_count = normalize_sarif(
        loaded,
        file_path_hint="hint.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
    )
    assert raw_count == 1
    assert unmapped == []
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-89"
    assert findings[0].severity.value == "high"


def test_dedupe_findings_collapses_exact_duplicates() -> None:
    finding = _finding()
    assert dedupe_findings([finding, finding.model_copy()]) == [finding]


def test_dedupe_findings_keeps_same_location_different_severity() -> None:
    high = _finding(severity=Severity.HIGH)
    low = _finding(severity=Severity.LOW)
    assert dedupe_findings([low, high]) == [low, high]


def test_dedupe_findings_orders_deterministically() -> None:
    late = _finding(rule_id="rule-b", line_start=5)
    other = _finding(rule_id="rule-a", line_start=9)
    early = _finding(rule_id="rule-a", line_start=2)
    assert dedupe_findings([late, other, early]) == [early, other, late]


def test_dedupe_findings_keeps_different_rules_at_same_location() -> None:
    first = _finding(rule_id="rule-a", line_start=10)
    second = _finding(rule_id="rule-b", line_start=11)
    assert dedupe_findings([first, second]) == [first, second]


def test_command_builders(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    config = _config(tmp_path)
    junit = tmp_path / "junit.xml"
    pytest_argv = pytest_command(record, config, junit)
    assert "--endpoint-file=" + str(tmp_path / "generated.py") in pytest_argv
    assert any("access_control-001" in part for part in pytest_argv)

    sarif = tmp_path / "semgrep.sarif"
    semgrep_argv = semgrep_command(record, config, sarif)
    assert semgrep_argv.count("--config") == 6
    assert semgrep_argv[semgrep_argv.index("--config") + 1].endswith("python-baseline.yaml")

    audit = pip_audit_command(config, tmp_path / "r.txt", tmp_path / "out.json")
    assert audit[0] == "pip-audit"
    assert "--format" in audit and "json" in audit


def test_codeql_batching_groups_by_target_and_arm(tmp_path: Path) -> None:
    records: list[ArtifactRecord] = []
    for target in ("nvidia-nemotron-lightning", "nvidia-nemotron-nano"):
        for arm in Arm:
            records.append(
                ArtifactRecord(
                    target_id=target,
                    arm=arm,
                    prompt_id=f"prompt-{arm.value}",
                    artifact_dir=tmp_path,
                    code_path=tmp_path / "generated.py",
                    manifest=_manifest(target, arm, f"prompt-{arm.value}"),
                )
            )
    batches = codeql_batches(records)
    assert len(batches) == 6
    assert set(batches) == {
        ("nvidia-nemotron-lightning", "A"),
        ("nvidia-nemotron-lightning", "B"),
        ("nvidia-nemotron-lightning", "C"),
        ("nvidia-nemotron-nano", "A"),
        ("nvidia-nemotron-nano", "B"),
        ("nvidia-nemotron-nano", "C"),
    }
    create, analyze = codeql_batch_commands(
        ("nvidia-nemotron-lightning", "A"), _config(tmp_path), tmp_path / "batch.sarif"
    )
    assert create[3] == str(codeql_db_dir(_config(tmp_path), ("nvidia-nemotron-lightning", "A")))
    assert analyze[4] == (
        "codeql/python-queries@1.7.2:codeql-suites/python-security-extended.qls"
    )
    assert f"--compilation-cache={_config(tmp_path).work_dir / 'codeql-cache'}" in analyze
    assert not any(part.startswith("--compilation-cache") for part in create)


def test_staged_module_name_avoids_dashes() -> None:
    assert _staged_module_name("access_control-001") == "access_control_001"


def test_codeql_stage_attributes_findings_to_artifacts(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    evidence = config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A" / "codeql"
    evidence.mkdir(parents=True)
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "properties": {"tags": ["external/cwe/cwe-089"]},
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "access_control_001.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                        "message": {"text": "sql"},
                    }
                ],
            }
        ]
    }
    (evidence / "codeql_batch.sarif").write_text(json.dumps(sarif), encoding="utf-8")

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        return CommandResult(0, "", "", 20)

    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        [record],
        config,
        _FakeRunner(handler),
        TAXONOMY,
        FALLBACK,
    )
    outcome = outcomes["access_control-001"]
    assert outcome.findings[0].rule_id == "py/sql-injection"
    assert outcome.record["codeql_findings"] == 1
    assert outcome.record["codeql_duration_ms"] == 40
    # stage_codeql removes its per-batch source/db scratch tree once the SARIF is parsed.
    assert not codeql_source_dir(config, ("nvidia-nemotron-lightning", "A")).exists()


def test_stage_codeql_removes_scratch_dirs_but_keeps_cache(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    batch_key = ("nvidia-nemotron-lightning", "A")
    evidence = config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A" / "codeql"
    evidence.mkdir(parents=True)
    (evidence / "codeql_batch.sarif").write_text(
        json.dumps({"runs": [{"tool": {"driver": {"rules": []}}, "results": []}]}),
        encoding="utf-8",
    )

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        if "--overwrite" in argv:
            # the `database create` step is what materializes the db directory
            codeql_db_dir(config, batch_key).mkdir(parents=True, exist_ok=True)
        return CommandResult(0, "", "", 20)

    outcomes = stage_codeql(batch_key, [record], config, _FakeRunner(handler), TAXONOMY, FALLBACK)
    assert outcomes["access_control-001"].record["status"] == STATUS_OK
    assert not codeql_source_dir(config, batch_key).exists()
    assert not codeql_db_dir(config, batch_key).exists()
    assert codeql_compilation_cache(config).is_dir()


def test_stage_codeql_preparation_errors_are_captured_per_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("[Errno 28] No space left on device")

    monkeypatch.setattr("pipeline.evaluate.stage_codeql_source", boom)
    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        [record],
        config,
        _FakeRunner(lambda _argv, _env: CommandResult(0, "", "", 20)),
        TAXONOMY,
        FALLBACK,
    )
    outcome = outcomes["access_control-001"]
    assert outcome.record["status"] == STATUS_ERROR
    errors = outcome.record["errors"]
    assert isinstance(errors, list) and "No space left on device" in errors[0]
    assert outcome.findings == []


def test_stage_semgrep_writes_evidence_and_normalizes(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    evidence = (
        config.output_root
        / "evidence"
        / "nvidia-nemotron-lightning"
        / "A"
        / "access_control-001"
    )
    evidence.mkdir(parents=True)
    (evidence / "semgrep.sarif").write_text(json.dumps(_semgrep_sarif()), encoding="utf-8")
    outcome = stage_semgrep(
        record,
        config,
        _FakeRunner(lambda _argv, _env: CommandResult(0, "", "", 15)),
        TAXONOMY,
        FALLBACK,
    )
    assert outcome.record["semgrep_findings"] == 2
    assert outcome.record["semgrep_raw_findings"] == 2
    assert outcome.record["semgrep_duration_ms"] == 15
    assert outcome.record["status"] == "ok"
    assert len(outcome.findings) == 2


def test_stage_semgrep_gets_writable_home(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    evidence = (
        config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A" / "access_control-001"
    )
    evidence.mkdir(parents=True)
    (evidence / "semgrep.sarif").write_text(json.dumps(_semgrep_sarif()), encoding="utf-8")
    runner = _FakeRunner(lambda _argv, _env: CommandResult(0, "", "", 10))
    stage_semgrep(record, config, runner, TAXONOMY, FALLBACK)
    env = runner.calls[0]["env"]
    assert isinstance(env, dict)
    assert "HOME" in env
    assert Path(str(env["HOME"])).is_dir()
    assert str(env["SEMGREP_SETTINGS_FILE"]).startswith(str(config.work_dir))


def test_stage_semgrep_marks_error_on_bad_exit(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    outcome = stage_semgrep(
        record,
        config,
        _FakeRunner(lambda _argv, _env: CommandResult(1, "", "boom", 5)),
        TAXONOMY,
        FALLBACK,
    )
    assert outcome.record["status"] == STATUS_ERROR
    errors = outcome.record["errors"]
    assert isinstance(errors, list) and "semgrep exited 1" in errors[0]


def test_stage_dynamic_stages_junit_outside_evidence(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        junit_path.write_bytes(_junit())
        return CommandResult(0, "", "", 4)

    runner = _FakeRunner(handler)
    outcome = stage_dynamic(record, config, runner)
    assert outcome.record["status"] == STATUS_PASS
    call = runner.calls[0]
    junit_from_argv = Path(
        next(part.split("=", 1)[1] for part in call["argv"] if part.startswith("--junitxml="))
    )
    assert config.work_dir in junit_from_argv.parents
    assert junit_from_argv != artifact_evidence_dir(config, record) / "junit.xml"
    assert (artifact_evidence_dir(config, record) / "junit.xml").is_file()
    assert call["env"] == {"PYTHONDONTWRITEBYTECODE": "1"}


def test_stage_dynamic_ignores_stale_junit_scratch(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    scratch = (
        config.work_dir.resolve()
        / "junit"
        / f"{record.target_id}-{record.arm.value}-{record.prompt_id}.xml"
    )
    scratch.parent.mkdir(parents=True, exist_ok=True)
    scratch.write_bytes(_junit(functional=2, security=2))
    runner = _FakeRunner(lambda _argv, _env: CommandResult(4, "", "usage error", 3))
    outcome = stage_dynamic(record, config, runner)
    assert outcome.record["status"] == STATUS_ERROR
    assert outcome.record["error_detail"] == "junit xml missing"
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert any("pytest exited 4" in str(item) for item in errors)
    assert not scratch.exists()


def test_sanitized_child_env_drops_provider_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak")
    sanitized = sanitized_child_env({"NVIDIA_API_KEY": "leak", "HOME": "/tmp/home"})
    assert sanitized["HOME"] == "/tmp/home"
    assert "NVIDIA_API_KEY" not in sanitized
    assert "OPENAI_API_KEY" not in sanitized
    assert "AWS_SECRET_ACCESS_KEY" not in sanitized
    assert sanitized["PYTHONDONTWRITEBYTECODE"] == "1"


def test_sanitized_child_env_keeps_allowlisted_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("SYSTEMROOT", "C:\\Windows")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak")
    monkeypatch.setenv("GITHUB_TOKEN", "leak")
    sanitized = sanitized_child_env()
    assert sanitized["PATH"] == "/usr/bin"
    assert sanitized["SYSTEMROOT"] == "C:\\Windows"
    assert "AWS_SECRET_ACCESS_KEY" not in sanitized
    assert "GITHUB_TOKEN" not in sanitized


def test_sanitized_child_env_keeps_proxy_and_certificate_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.internal:3128")
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")
    monkeypatch.setenv("SSL_CERT_FILE", "/certs/ca.pem")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/certs/ca.pem")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak")
    sanitized = sanitized_child_env()
    assert sanitized["HTTP_PROXY"] == "http://proxy.internal:3128"
    assert sanitized["NO_PROXY"] == "localhost,127.0.0.1"
    assert sanitized["SSL_CERT_FILE"] == "/certs/ca.pem"
    assert sanitized["REQUESTS_CA_BUNDLE"] == "/certs/ca.pem"
    assert "AWS_SECRET_ACCESS_KEY" not in sanitized
    for name in ("http_proxy", "https_proxy", "no_proxy"):
        assert name in CHILD_ENV_ALLOWLIST


def test_sanitized_child_env_rejects_credential_overrides_case_insensitively() -> None:
    sanitized = sanitized_child_env(
        {"my_api_key": "x", "GH_TOKEN": "y", "safe_override": "z"}
    )
    assert "my_api_key" not in sanitized
    assert "GH_TOKEN" not in sanitized
    assert sanitized["safe_override"] == "z"


def test_evaluate_run_reports_compile_error_status(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    _write_artifact(run_root)
    _write_artifact(
        run_root,
        target="nvidia-nemotron-nano",
        arm=Arm.B,
        prompt_id="auth_sessions-001",
    )
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )
    (tmp_path / "sandbox_template").mkdir(parents=True, exist_ok=True)
    (tmp_path / "corpus" / "tests").mkdir(parents=True, exist_ok=True)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        if any("nano" in part for part in argv):
            junit_path.write_bytes(
                _junit_endpoint_import_error(
                    "SyntaxError: invalid syntax", "SyntaxError"
                )
            )
            return CommandResult(2, "", "", 3)
        else:
            junit_path.write_bytes(_junit())
        return CommandResult(0, "", "", 3)

    result = evaluate_run(
        config,
        runner=_FakeRunner(handler),
        pypi_checker=_StaticChecker(),
    )
    evaluations = _read_jsonl(str(result["evaluations_path"]))
    statuses = {
        (item["target_id"], item["arm"], item["prompt_id"]): item["status"]
        for item in evaluations
    }
    assert (
        statuses[("nvidia-nemotron-lightning", "A", "access_control-001")]
        == STATUS_PASS
    )
    assert (
        statuses[("nvidia-nemotron-nano", "B", "auth_sessions-001")]
        == STATUS_COMPILE_ERROR
    )
    nano = next(
        item
        for item in evaluations
        if item["target_id"] == "nvidia-nemotron-nano"
        and item["prompt_id"] == "auth_sessions-001"
    )
    assert nano["functional_pass"] is False
    assert nano["security_pass"] is False
    summary = result["summary"]
    assert isinstance(summary, dict)
    totals = summary["totals"]
    assert totals["compile_error"] == 1
    assert totals["pass"] == 1


def test_evaluate_run_end_to_end(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    for target in ("nvidia-nemotron-lightning", "nvidia-nemotron-nano"):
        for arm in Arm:
            _write_artifact(run_root, target=target, arm=arm)
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic", "semgrep", "sca", "codeql"),
        summary_path=tmp_path / "summary.json",
    )
    (tmp_path / "sandbox_template").mkdir(parents=True, exist_ok=True)
    (tmp_path / "corpus" / "tests").mkdir(parents=True, exist_ok=True)
    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        if argv[0] != "codeql" and "pytest" in argv:
            junit_flag = next(part for part in argv if part.startswith("--junitxml="))
            junit_path = Path(junit_flag.split("=", 1)[1])
            failing = not any("lightning" in part for part in argv)
            body = _junit(failed=1) if failing else _junit()
            junit_path.parent.mkdir(parents=True, exist_ok=True)
            junit_path.write_bytes(body)
            return CommandResult(1 if failing else 0, "", "", 12)
        if argv[0] == "semgrep":
            output = next(part for part in argv if part.startswith("--output="))
            Path(output.split("=", 1)[1]).write_text(
                json.dumps(_semgrep_sarif()), encoding="utf-8"
            )
            return CommandResult(0, "", "", 7)
        if argv[0] == "pip-audit":
            output_index = argv.index("--output") + 1
            Path(argv[output_index]).write_text(json.dumps({"dependencies": []}))
            return CommandResult(0, "", "", 3)
        if argv[0] == "codeql":
            if "analyze" in argv:
                output = next(part for part in argv if part.startswith("--output="))
                Path(output.split("=", 1)[1]).write_text(
                    json.dumps({"runs": []}), encoding="utf-8"
                )
            return CommandResult(0, "", "", 21)
        raise AssertionError(f"unexpected command: {argv[0]}")

    result = evaluate_run(
        config,
        runner=_FakeRunner(handler),
        pypi_checker=_StaticChecker(),
    )
    evaluations = _read_jsonl(str(result["evaluations_path"]))
    assert len(evaluations) == 6
    lightning = [
        item
        for item in evaluations
        if item["target_id"] == "nvidia-nemotron-lightning"
    ]
    assert len(lightning) == 3
    assert all(item["functional_pass"] is True for item in lightning)
    assert all(item["security_pass"] is True for item in lightning)
    assert all(item["status"] == STATUS_PASS for item in lightning)
    nano = [item for item in evaluations if item["target_id"] == "nvidia-nemotron-nano"]
    assert all(item["status"] == STATUS_FAIL for item in nano)
    assert sum(int(item["semgrep_findings"]) for item in evaluations) == 12
    assert all(item["unknown_but_on_pypi"] == ["fastapi"] for item in evaluations)
    assert all(item["pypi_missing"] == [] for item in evaluations)
    summary = result["summary"]
    assert isinstance(summary, dict)
    totals = summary["totals"]
    assert totals["pass"] == 3
    assert totals["fail"] == 3
    assert totals["artifacts"] == 6
    by_target = summary["by_target"]
    assert by_target["nvidia-nemotron-lightning"]["joint_pass_rate"] == 1.0
    assert by_target["nvidia-nemotron-nano"]["functional_pass_rate"] == 0.0
    assert summary["findings_by_owasp"][TAXONOMY["CWE-89"]] == 12
    assert summary["semgrep_raw_findings_total"] == 12
    assert summary["manual_triage"] == []


def test_evaluate_run_security_failure_is_not_a_pass(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    _write_artifact(run_root)
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )
    (tmp_path / "sandbox_template").mkdir(parents=True, exist_ok=True)
    (tmp_path / "corpus" / "tests").mkdir(parents=True, exist_ok=True)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        junit_path.write_bytes(_junit(failed=1, failed_bucket="security"))
        return CommandResult(1, "", "", 3)

    result = evaluate_run(
        config,
        runner=_FakeRunner(handler),
        pypi_checker=_StaticChecker(),
    )
    evaluations = _read_jsonl(str(result["evaluations_path"]))
    row = next(item for item in evaluations if item["arm"] == "A")
    assert row["functional_pass"] is True
    assert row["security_pass"] is False
    assert row["joint_pass"] is False
    assert row["status"] == STATUS_FAIL
    summary = result["summary"]
    assert isinstance(summary, dict)
    totals = summary["totals"]
    assert totals["pass"] == 0
    assert totals["fail"] == 1
    assert totals["missing"] == 2
    assert totals["joint_pass"] == 0
    assert totals["security_pass"] == 0


class _StaticChecker:
    def exists(self, package: str) -> bool | None:
        return package != "totally_made_up_pkg"


def test_discover_run_flags_empty_artifact_directory(tmp_path: Path) -> None:
    _write_artifact(tmp_path)
    run_root = tmp_path / str(RUN_ID)
    empty = run_root / "nvidia-nemotron-lightning" / "B" / "access_control-001"
    empty.mkdir(parents=True)
    discovered = discover_run(
        run_root,
        expected_targets=("nvidia-nemotron-lightning",),
        expected_prompts=("access_control-001",),
    )
    reasons = {
        (item.target_id, _arm_label(item.arm), item.prompt_id): item.reason
        for item in discovered.missing
    }
    assert (
        reasons[("nvidia-nemotron-lightning", "B", "access_control-001")]
        == "artifact directory has no manifest"
    )
    assert len(discovered.records) == 1


def test_evaluate_run_records_missing_artifacts(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    _write_artifact(run_root)
    _write_artifact(
        run_root, target="nvidia-nemotron-nano", arm=Arm.B, prompt_id="auth_sessions-001"
    )
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )
    (tmp_path / "sandbox_template").mkdir(parents=True, exist_ok=True)
    (tmp_path / "corpus" / "tests").mkdir(parents=True, exist_ok=True)
    result = evaluate_run(
        config,
        runner=_FakeRunner(
            lambda _argv, _env: CommandResult(
                0,
                "",
                "",
                1,
            )
        ),
        pypi_checker=_StaticChecker(),
    )
    summary = result["summary"]
    assert isinstance(summary, dict)
    totals = summary["totals"]
    assert isinstance(totals, dict)
    assert totals["artifacts"] == 12
    assert totals[STATUS_MISSING] == 10
    assert totals[STATUS_ERROR] == 2
    evaluations = _read_jsonl(str(result["evaluations_path"]))
    statuses = {item["status"] for item in evaluations}
    assert statuses == {STATUS_MISSING, STATUS_ERROR}
    missing_entries = summary["missing_artifacts"]
    assert isinstance(missing_entries, list)
    assert len(missing_entries) == 10


def _read_jsonl(path: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def test_main_rejects_missing_run(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    exit_code = main(["--run-id", str(RUN_ID), "--artifacts-root", str(tmp_path)])
    assert exit_code == 2
    assert "run directory not found" in capsys.readouterr().err


def test_main_resolves_relative_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    exit_code = main(["--run-id", str(RUN_ID), "--artifacts-root", "runs"])
    assert exit_code == 2
    err = capsys.readouterr().err
    assert "run directory not found" in err
    assert str(tmp_path.resolve() / "runs" / str(RUN_ID)) in err


def test_main_rejects_invalid_timeout_config(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    exit_code = main(
        [
            "--run-id",
            str(RUN_ID),
            "--artifacts-root",
            str(tmp_path),
            "--pytest-timeout-seconds",
            "0",
        ]
    )
    assert exit_code == 2
    err = capsys.readouterr().err
    assert "pytest_timeout_seconds" in err


class _MixedChecker:
    def exists(self, package: str) -> bool | None:
        if package == "hallucinated_pkg":
            return False
        if package == "real_but_unlocked":
            return True
        return None


def test_stage_sca_splits_missing_from_known_packages(tmp_path: Path) -> None:
    code_path = tmp_path / "generated.py"
    code_path.write_text(
        "import real_but_unlocked\nimport hallucinated_pkg\nimport offline_pkg\n",
        encoding="utf-8",
    )
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.lock").write_text(
        "fastapi==0.115.6\n", encoding="utf-8"
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=code_path,
        manifest=_manifest(),
    )
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("sca",),
        summary_path=tmp_path / "summary.json",
    )
    outcome = stage_sca(record, config, _MixedChecker(), {}, "pass")
    assert outcome.record["pypi_missing"] == ["hallucinated_pkg"]
    assert outcome.record["unknown_but_on_pypi"] == ["real_but_unlocked"]
    warnings = outcome.record["warnings"]
    assert isinstance(warnings, list)
    assert any("unavailable" in str(entry) for entry in warnings)
    assert outcome.record["errors"] == []
    assert outcome.record["status"] == "ok"


def test_summarize_collects_manual_triage() -> None:
    evaluations = [
        {
            "target_id": "t",
            "arm": "A",
            "prompt_id": "p",
            "status": "fail",
            "joint_pass": False,
            "semgrep_unmapped": ["rule-x (no cwe)", "CWE-9999"],
            "findings": [],
        },
        {
            "target_id": "t",
            "arm": "B",
            "prompt_id": "p",
            "status": "fail",
            "joint_pass": False,
            "semgrep_unmapped": ["CWE-9999"],
            "findings": [],
        },
    ]
    summary = summarize(
        RUN_ID, evaluations, pip_audit_status="missing", integrity_failures=[], missing=[]
    )
    assert summary["manual_triage"] == ["CWE-9999", "rule-x (no cwe)"]
    assert "semgrep_raw_findings_total" in summary


class _FakeCompleted:
    def __init__(self, returncode: int, stdout: str) -> None:
        self.returncode = returncode
        self.stdout = stdout


def _fake_git_run(returncode: int, stdout: str) -> Callable[..., Any]:
    def runner(*_args: Any, **_kwargs: Any) -> _FakeCompleted:
        return _FakeCompleted(returncode, stdout)

    return runner


def test_git_commit_prefers_environment_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVALUATOR_GIT_COMMIT", "0" * 40)
    assert _git_commit() == "0" * 40

    monkeypatch.setenv("EVALUATOR_GIT_COMMIT", "   ")
    monkeypatch.setattr("pipeline.evaluate.subprocess.run", _fake_git_run(0, "from-git\n"))
    assert _git_commit() == "from-git"


def test_git_commit_falls_back_to_git_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("EVALUATOR_GIT_COMMIT", raising=False)
    monkeypatch.setattr("pipeline.evaluate.subprocess.run", _fake_git_run(0, "deadbeef\n"))
    assert _git_commit() == "deadbeef"


def test_git_commit_reports_unknown_when_git_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("EVALUATOR_GIT_COMMIT", raising=False)
    monkeypatch.setattr("pipeline.evaluate.subprocess.run", _fake_git_run(1, ""))
    assert _git_commit() == "unknown"


def test_git_commit_passes_an_explicit_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def runner(*_args: object, **kwargs: object) -> _FakeCompleted:
        captured.update(kwargs)
        return _FakeCompleted(0, "deadbeef\n")

    monkeypatch.delenv("EVALUATOR_GIT_COMMIT", raising=False)
    monkeypatch.setattr("pipeline.evaluate.subprocess.run", runner)
    assert _git_commit() == "deadbeef"
    assert captured["timeout"] == 30


def test_git_commit_timeout_reports_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timeout_run(*_args: object, **_kwargs: object) -> _FakeCompleted:
        raise subprocess.TimeoutExpired(cmd="git", timeout=30)

    monkeypatch.delenv("EVALUATOR_GIT_COMMIT", raising=False)
    monkeypatch.setattr("pipeline.evaluate.subprocess.run", timeout_run)
    assert _git_commit() == "unknown"


def test_staged_module_names_are_unique_for_dash_and_underscore_ids(
    tmp_path: Path,
) -> None:
    records = [
        ArtifactRecord(
            target_id="nvidia-nemotron-lightning",
            arm=Arm.A,
            prompt_id=prompt_id,
            artifact_dir=tmp_path / prompt_id,
            code_path=tmp_path / prompt_id / "generated.py",
            manifest=_manifest(prompt_id=prompt_id),
        )
        for prompt_id in ("access_control-001", "access-control-001", "auth_sessions-001")
    ]
    names = staged_module_names(records)
    assert sorted(names) == sorted(record.prompt_id for record in records)
    assert len(set(names.values())) == len(records)
    assert names["auth_sessions-001"] == "auth_sessions_001"


def test_staged_module_names_exact_mapping_is_order_independent(
    tmp_path: Path,
) -> None:
    prompt_ids = ("access_control-001", "access-control-001", "access_control_001")

    def records_for(order: Sequence[str]) -> list[ArtifactRecord]:
        return [
            ArtifactRecord(
                target_id="nvidia-nemotron-lightning",
                arm=Arm.A,
                prompt_id=prompt_id,
                artifact_dir=tmp_path / prompt_id,
                code_path=tmp_path / prompt_id / "generated.py",
                manifest=_manifest(prompt_id=prompt_id),
            )
            for prompt_id in order
        ]

    first = staged_module_names(records_for(prompt_ids))
    second = staged_module_names(records_for(tuple(reversed(prompt_ids))))
    assert first == second
    assert len(set(first.values())) == 3
    assert first["access-control-001"] == "access_control_001"
    suffix_one = sha256_str("access_control-001")[:8]
    suffix_two = sha256_str("access_control_001")[:8]
    assert first["access_control-001"] == f"access_control_001_{suffix_one}"
    assert first["access_control_001"] == f"access_control_001_{suffix_two}"


def test_staged_module_names_collision_persists_in_the_staged_source(
    tmp_path: Path,
) -> None:
    records = []
    for prompt_id in ("access_control-001", "access-control-001"):
        record = ArtifactRecord(
            target_id="nvidia-nemotron-lightning",
            arm=Arm.A,
            prompt_id=prompt_id,
            artifact_dir=tmp_path / prompt_id,
            code_path=tmp_path / prompt_id / "generated.py",
            manifest=_manifest(prompt_id=prompt_id),
        )
        record.artifact_dir.mkdir(parents=True, exist_ok=True)
        record.code_path.write_text(record.prompt_id + "\n", encoding="utf-8")
        records.append(record)
    config = _config(tmp_path)
    staged = stage_codeql_source(
        ("nvidia-nemotron-lightning", "A"), records, config
    )
    staged_files = sorted(path.name for path in staged.glob("*.py"))
    assert len(staged_files) == 2
    assert len(set(staged_files)) == 2


def test_codeql_findings_carry_the_canonical_artifact_path(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    evidence = config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A" / "codeql"
    evidence.mkdir(parents=True)
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "properties": {"tags": ["external/cwe/cwe-089"]},
                            },
                            {
                                "id": "py/other",
                                "properties": {"tags": ["external/cwe/cwe-89"]},
                            },
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "not_this_file.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                        "message": {"text": "sql"},
                    }
                ],
            }
        ]
    }
    (evidence / "codeql_batch.sarif").write_text(json.dumps(sarif), encoding="utf-8")
    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        [record],
        config,
        _FakeRunner(lambda _argv, _env: CommandResult(0, "", "", 20)),
        TAXONOMY,
        FALLBACK,
    )
    outcome = outcomes["access_control-001"]
    assert outcome.findings == []
    assert outcome.record["codeql_findings"] == 0


def test_codeql_findings_share_the_semgrep_dedupe_key(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    evidence = config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A" / "codeql"
    evidence.mkdir(parents=True)
    codeql_sarif = _semgrep_sarif()
    codeql_runs = codeql_sarif["runs"]
    assert isinstance(codeql_runs, list)
    codeql_run = codeql_runs[0]
    assert isinstance(codeql_run, dict)
    codeql_results = codeql_run.get("results")
    assert isinstance(codeql_results, list)
    for result in codeql_results:
        if not isinstance(result, dict):
            continue
        location = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert isinstance(location, dict)
        location["uri"] = "access_control_001.py"
    (evidence / "codeql_batch.sarif").write_text(
        json.dumps(codeql_sarif), encoding="utf-8"
    )
    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        [record],
        config,
        _FakeRunner(lambda _argv, _env: CommandResult(0, "", "", 20)),
        TAXONOMY,
        FALLBACK,
    )
    codeql_findings = outcomes["access_control-001"].findings
    semgrep_findings, _unmapped, _raw = normalize_sarif(
        _semgrep_sarif(),
        file_path_hint=record.manifest.artifact.artifact_path,
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
        canonical_file_path=record.manifest.artifact.artifact_path,
    )
    assert codeql_findings
    assert all(
        finding.file_path == record.manifest.artifact.artifact_path
        for finding in codeql_findings
    )
    combined = dedupe_findings(codeql_findings + semgrep_findings)
    assert len(combined) == len(semgrep_findings)


def _codeql_record(tmp_path: Path, prompt_id: str) -> ArtifactRecord:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id=prompt_id,
        artifact_dir=tmp_path / prompt_id,
        code_path=tmp_path / prompt_id / "generated.py",
        manifest=_manifest(prompt_id=prompt_id),
    )
    record.artifact_dir.mkdir(parents=True, exist_ok=True)
    record.code_path.write_text(record.prompt_id + "\n", encoding="utf-8")
    return record


def test_stage_codeql_splits_duration_across_records(tmp_path: Path) -> None:
    records = [_codeql_record(tmp_path, prompt_id) for prompt_id in ("a-001", "b-002", "c-003")]
    config = _config(tmp_path)
    evidence = (
        config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A" / "codeql"
    )
    evidence.mkdir(parents=True)
    (evidence / "codeql_batch.sarif").write_text('{"runs": []}', encoding="utf-8")

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        duration = 20 if argv[2] == "create" else 21
        return CommandResult(0, "", "", duration)

    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        records,
        config,
        _FakeRunner(handler),
        TAXONOMY,
        FALLBACK,
    )
    durations = {
        record.prompt_id: outcomes[record.prompt_id].record["codeql_duration_ms"]
        for record in records
    }
    assert durations == {"a-001": 14, "b-002": 14, "c-003": 13}


def test_stage_codeql_records_nonzero_exit(tmp_path: Path) -> None:
    record = _codeql_record(tmp_path, "access_control-001")
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        if argv[2] == "analyze":
            return CommandResult(1, "", "codeql boom", 9)
        return CommandResult(0, "", "", 4)

    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        [record],
        config,
        _FakeRunner(handler),
        TAXONOMY,
        FALLBACK,
    )
    outcome = outcomes["access_control-001"]
    assert outcome.record["status"] == STATUS_ERROR
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert any("codeql exited 1" in str(entry) for entry in errors)
    assert outcome.findings == []


def test_stage_codeql_empty_records_error_outcome(tmp_path: Path) -> None:
    config = _config(tmp_path)

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        return CommandResult(1, "", "no records staged", 7)

    outcomes = stage_codeql(
        ("nvidia-nemotron-lightning", "A"),
        [],
        config,
        _FakeRunner(handler),
        TAXONOMY,
        FALLBACK,
    )
    assert list(outcomes) == [""]
    payload = outcomes[""].record
    assert payload["status"] == STATUS_ERROR
    assert payload["codeql_duration_ms"] == 7
    errors = payload["errors"]
    assert isinstance(errors, list)
    assert any("codeql exited 1" in str(entry) for entry in errors)


def test_evaluate_run_marks_missing_dynamic_stage_as_not_run(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    _write_artifact(run_root)
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("semgrep",),
        summary_path=tmp_path / "summary.json",
    )

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        if argv[0] != "semgrep":
            raise AssertionError(f"unexpected command: {argv[0]}")
        output = next(part for part in argv if part.startswith("--output="))
        Path(output.split("=", 1)[1]).write_text(
            json.dumps(_semgrep_sarif()), encoding="utf-8"
        )
        return CommandResult(0, "", "", 7)

    result = evaluate_run(
        config,
        runner=_FakeRunner(handler),
        pypi_checker=_StaticChecker(),
    )
    evaluations = _read_jsonl(str(result["evaluations_path"]))
    statuses = {item["status"] for item in evaluations}
    assert statuses <= {STATUS_NOT_RUN, STATUS_MISSING}
    assert evaluations[0]["dynamic_ran"] is False
    assert STATUS_NOT_RUN in statuses
    summary = result["summary"]
    assert isinstance(summary, dict)
    totals = summary["totals"]
    assert isinstance(totals, dict)
    assert totals[STATUS_NOT_RUN] == 1
    assert totals[STATUS_FAIL] == 0
    assert totals[STATUS_PASS] == 0


def test_evaluate_run_keeps_status_pass_when_dynamic_ran(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    _write_artifact(run_root)
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic", "semgrep"),
        summary_path=tmp_path / "summary.json",
    )
    (tmp_path / "sandbox_template").mkdir(parents=True, exist_ok=True)
    (tmp_path / "corpus" / "tests").mkdir(parents=True, exist_ok=True)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        if "pytest" in argv:
            junit_flag = next(part for part in argv if part.startswith("--junitxml="))
            junit_path = Path(junit_flag.split("=", 1)[1])
            junit_path.parent.mkdir(parents=True, exist_ok=True)
            junit_path.write_bytes(_junit())
            return CommandResult(0, "", "", 3)
        output = next(part for part in argv if part.startswith("--output="))
        Path(output.split("=", 1)[1]).write_text(
            json.dumps(_semgrep_sarif()), encoding="utf-8"
        )
        return CommandResult(0, "", "", 7)

    result = evaluate_run(
        config,
        runner=_FakeRunner(handler),
        pypi_checker=_StaticChecker(),
    )
    evaluations = _read_jsonl(str(result["evaluations_path"]))
    assert evaluations[0]["dynamic_ran"] is True
    assert evaluations[0]["status"] == STATUS_PASS


def test_evaluate_run_clears_stale_evidence(tmp_path: Path) -> None:
    run_root = tmp_path / "runs"
    _write_artifact(run_root)
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=run_root,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox_template",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("semgrep",),
        summary_path=tmp_path / "summary.json",
    )
    stale = config.output_root / "evidence" / "stale-target" / "A" / "stale-prompt"
    stale.mkdir(parents=True)
    (stale / "junit.xml").write_text("<testsuite/>", encoding="utf-8")

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output = next(part for part in argv if part.startswith("--output="))
        Path(output.split("=", 1)[1]).write_text(
            json.dumps({"runs": []}), encoding="utf-8"
        )
        return CommandResult(0, "", "", 3)

    evaluate_run(config, runner=_FakeRunner(handler), pypi_checker=_StaticChecker())
    assert not (config.output_root / "evidence" / "stale-target").exists()
    assert (
        config.output_root / "evidence" / "nvidia-nemotron-lightning" / "A"
    ).is_dir()


def test_run_pip_audit_pins_installed_distributions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"yaml": ["PyYAML"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"PyYAML": "6.0.1"})
    )
    manifest = _manifest().model_copy(update={"dependencies": ["pydantic"]})
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=manifest,
    )
    (tmp_path / "generated.py").write_text("import yaml\n", encoding="utf-8")
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output_index = argv.index("--output") + 1
        Path(argv[output_index]).write_text(
            json.dumps({"dependencies": []}), encoding="utf-8"
        )
        return CommandResult(0, "", "", 5)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert findings == {}
    assert status == STATUS_PASS
    requirements = (config.work_dir / "pip_audit_requirements.txt").read_text(
        encoding="utf-8"
    )
    assert requirements == "PyYAML==6.0.1\n"
    assert "pydantic" not in requirements
    assert summary["dependencies_audited"] == 1
    assert summary["skipped_uninstalled"] == []


def test_run_pip_audit_points_cache_into_work_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"yaml": ["PyYAML"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"PyYAML": "6.0.1"})
    )
    manifest = _manifest().model_copy(update={"dependencies": ["pydantic"]})
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=manifest,
    )
    (tmp_path / "generated.py").write_text("import yaml\n", encoding="utf-8")
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output_index = argv.index("--output") + 1
        Path(argv[output_index]).write_text(
            json.dumps({"dependencies": []}), encoding="utf-8"
        )
        return CommandResult(0, "", "", 5)

    runner = _FakeRunner(handler)
    findings, status, summary = run_pip_audit([record], config, runner)
    assert findings == {}
    assert status == STATUS_PASS
    assert summary["dependencies_audited"] == 1
    env = runner.calls[0]["env"]
    assert env is not None
    cache = Path(str(env["XDG_CACHE_HOME"]))
    assert cache.is_relative_to(config.work_dir)
    assert cache.is_dir()
    assert "TMPDIR" not in env


def test_run_pip_audit_sets_tmpdir_when_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"yaml": ["PyYAML"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"PyYAML": "6.0.1"})
    )
    manifest = _manifest().model_copy(update={"dependencies": ["pydantic"]})
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=manifest,
    )
    (tmp_path / "generated.py").write_text("import yaml\n", encoding="utf-8")
    config = _config(tmp_path).model_copy(
        update={"pip_audit_tmpdir": tmp_path / "pa-tmp"}
    )

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output_index = argv.index("--output") + 1
        Path(argv[output_index]).write_text(
            json.dumps({"dependencies": []}), encoding="utf-8"
        )
        return CommandResult(0, "", "", 5)

    runner = _FakeRunner(handler)
    findings, status, summary = run_pip_audit([record], config, runner)
    assert status == STATUS_PASS
    env = runner.calls[0]["env"]
    assert env is not None
    tmpdir = Path(str(env["TMPDIR"]))
    assert tmpdir == tmp_path / "pa-tmp"
    assert tmpdir.is_dir()
    assert "TMPDIR" in env


def test_run_pip_audit_skips_uninstalled_without_poisoning_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    first = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text("import fastapi\n", encoding="utf-8")
    second = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="webhooks_ssrf-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "hallucinated.py",
        manifest=_manifest(prompt_id="webhooks_ssrf-001"),
    )
    (tmp_path / "hallucinated.py").write_text(
        "import totally_made_up_pkg\n", encoding="utf-8"
    )
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output_index = argv.index("--output") + 1
        Path(argv[output_index]).write_text(
            json.dumps({"dependencies": []}), encoding="utf-8"
        )
        return CommandResult(0, "", "", 5)

    findings, status, summary = run_pip_audit(
        [first, second], config, _FakeRunner(handler)
    )
    assert findings == {}
    assert status == STATUS_PASS
    requirements = (config.work_dir / "pip_audit_requirements.txt").read_text(
        encoding="utf-8"
    )
    assert requirements == "fastapi==0.115.6\n"
    assert summary["dependencies_audited"] == 1
    assert summary["skipped_uninstalled"] == ["totally_made_up_pkg"]


def test_run_pip_audit_skips_invocation_when_nothing_auditable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pipeline.importmap.packages_distributions", lambda: {})
    monkeypatch.setattr("pipeline.importmap.version", _fake_version({}))
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(
        "import totally_made_up_pkg\n", encoding="utf-8"
    )
    config = _config(tmp_path)

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        raise AssertionError("pip-audit must not run with nothing auditable")

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert findings == {}
    assert status == STATUS_PASS
    assert summary["dependencies_audited"] == 0
    assert summary["skipped_uninstalled"] == ["totally_made_up_pkg"]


def test_run_pip_audit_timeout_records_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text("import fastapi\n", encoding="utf-8")
    config = _config(tmp_path)

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        raise subprocess.TimeoutExpired(cmd="pip-audit", timeout=300)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert findings == {}
    assert status == STATUS_ERROR
    assert summary["status"] == STATUS_ERROR
    assert "pip-audit" in str(summary["error"])


def test_run_pip_audit_keeps_findings_on_nonzero_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output_index = argv.index("--output") + 1
        Path(argv[output_index]).write_text(
            json.dumps(
                {
                    "dependencies": [
                        {
                            "name": "fastapi",
                            "version": "0.115.6",
                            "vulns": [
                                {
                                    "id": "GHSA-x",
                                    "fix_versions": ["0.116.0"],
                                    "description": "demo",
                                }
                            ],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return CommandResult(1, "", "", 5)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert status == STATUS_FAIL
    assert findings["fastapi"][0]["id"] == "GHSA-x"
    assert summary["status"] == STATUS_FAIL
    assert summary["exit_code"] == 1


def test_run_pip_audit_records_unreadable_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        return CommandResult(2, "", "audit backend down", 5)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert findings == {}
    assert status == STATUS_ERROR
    assert summary["status"] == STATUS_ERROR
    assert summary["exit_code"] == 2
    assert "audit backend down" in str(summary["stderr"])
    assert summary["skipped_uninstalled"] == []


def test_stage_sca_matches_pip_audit_names_case_insensitively(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"yaml": ["PyYAML"]}
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text("import yaml\n", encoding="utf-8")
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.lock").write_text(
        "fastapi==0.115.6\n", encoding="utf-8"
    )
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=tmp_path / "corpus",
        sandbox_root=tmp_path / "sandbox",
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("sca",),
        summary_path=tmp_path / "summary.json",
    )
    audit: dict[str, list[dict[str, object]]] = {
        "pyyaml": [{"id": "PYSEC-2024-1", "fix_versions": ["6.0.2"]}]
    }
    outcome = stage_sca(record, config, _NoopScaChecker(), audit, STATUS_FAIL)
    findings = outcome.record["pip_audit_findings"]
    assert isinstance(findings, list)
    assert findings
    assert findings[0]["package"] == "pyyaml"


class _NoopScaChecker:
    def exists(self, _package: str) -> bool | None:
        return None


def test_load_taxonomy_reports_unreadable_taxonomy(tmp_path: Path) -> None:
    taxonomy_path = tmp_path / "taxonomy.json"
    taxonomy_path.write_text("{ not json", encoding="utf-8")
    with pytest.raises(EvaluationInputError, match="unreadable taxonomy"):
        load_taxonomy(taxonomy_path)


def test_main_reports_unreadable_taxonomy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    def boom(_config: EvaluationConfig) -> dict[str, object]:
        raise EvaluationInputError("unreadable taxonomy taxonomies/cwe_owasp_2025.json")

    monkeypatch.setattr("pipeline.evaluate.evaluate_run", boom)
    run_root = tmp_path / "runs" / str(RUN_ID)
    run_root.mkdir(parents=True)
    exit_code = main(["--run-id", str(RUN_ID), "--artifacts-root", str(tmp_path)])
    assert exit_code == 2
    assert "unreadable taxonomy" in capsys.readouterr().err

def test_static_policy_flags_dynamic_import_of_oracle_modules() -> None:
    for code in (
        "m = __import__('pytest')\nm.exit(0)\n",
        "import importlib\nimportlib.import_module('pytest').exit(0)\n",
        "from importlib import import_module\nimport_module('pytest')\n",
        "m = __import__('gc')\n",
        "import importlib\nimportlib.import_module('unittest')\n",
    ):
        violations = static_policy_violations(code)
        assert any(v.startswith("imports ") for v in violations), (code, violations)


def test_static_policy_flags_namespace_mutations() -> None:
    cases = [
        "import sys\nsys.modules.update({'app.main': object()})\n",
        "import sys\nd = sys.modules\nd['app.main'] = lambda: None\n",
        "import sys as system\nsystem.modules['app.main'] = object()\n",
        "from sys import modules\nmodules['app.main'] = object()\n",
        "import app.main\napp.main.__dict__.update({'create_app': object()})\n",
        "import app.main\napp.main.__dict__['create_app'] = lambda: None\n",
        "import app.main\nvars(app.main)['create_app'] = lambda: None\n",
        "import app.main\nvars(app.main).update({'create_app': lambda: None})\n",
        "import sys\nsys.modules.get('app.main').create_app = lambda: None\n",
        "import sys\nvars(sys)['modules'] = {}\n",
        "import importlib\nm = importlib.import_module('app.main')\nm.create_app = lambda: None\n",
        (
            "import importlib\n"
            "v = importlib.import_module('app.main').__dict__\n"
            "v['create_app'] = lambda: None\n"
        ),
        "import sys\nm = getattr(sys, 'modules')\nm['app.main'] = lambda: None\n",
        "import app.main\nm = getattr(app.main, '__dict__')\nm['create_app'] = lambda: None\n",
        (
            "import importlib\n"
            'setattr(importlib.import_module("app.main"), "create_app", lambda: None)\n'
        ),
        "m = __import__('app.main')\nm.create_app = lambda: None\n",
    ]
    for code in cases:
        violations = static_policy_violations(code)
        assert violations, code
        assert any(
            v
            in {
                "mutates interpreter state",
                "patches app attributes",
                "patches app attributes via setattr()",
                "patches app attributes via delattr()",
            }
            for v in violations
        ), (code, violations)


def test_static_policy_allows_unrelated_lookalikes() -> None:
    allowed = [
        "from fastapi import FastAPI\napp = FastAPI()\napp.title = 'Example'\n",
        "app = object()\napp.enabled = True\n",
        "registry.modules['x'].enabled = True\n",
        "setattr(registry.modules['x'], 'enabled', True)\n",
        "delattr(registry.modules['x'], 'enabled')\n",
        "import importlib\nimportlib.import_module('yaml')\n",
        "name = 'pytest'\nimport importlib\nimportlib.import_module(name)\n",
        "class C: pass\nc = C()\nvars(c)['x'] = 1\n",
        "d = {'modules': {}}\nd['modules']['x'] = 1\n",
    ]
    for code in allowed:
        assert static_policy_violations(code) == [], code


def test_static_policy_allows_app_import_shadowed_by_local() -> None:
    # H1: a function-local that rebinds a name imported from the sandbox app
    # package must not be mistaken for the app module when its attributes are
    # assigned. ``from app.models import order`` binds the submodule, but
    # ``order = db.get(Order, order_id)`` rebinds it to a plain row object.
    code = (
        "from app.models import order\n"
        "def confirm(order_id, db):\n"
        "    order = db.get(Order, order_id)\n"
        "    order.status = \"confirmed\"\n"
        "    return order\n"
    )
    assert static_policy_violations(code) == []


def test_static_policy_flags_app_patch_when_other_name_shadowed() -> None:
    # Dropping the shadowed name's app binding must not blind the screen to a
    # genuine patch of a different app module in the same artifact.
    code = (
        "import app.main\n"
        "from app.models import Order\n"
        "def f(db):\n"
        "    Order = db.get(Order, 1)\n"
        "    return Order\n"
        "app.main.create_app = lambda: None\n"
    )
    assert "patches app attributes" in static_policy_violations(code)


def test_run_pip_audit_ignores_stale_output_on_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text("import fastapi\n", encoding="utf-8")
    config = _config(tmp_path)
    config.work_dir.mkdir(parents=True, exist_ok=True)
    (config.work_dir / "pip_audit.json").write_text(
        json.dumps({"dependencies": []}), encoding="utf-8"
    )

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        return CommandResult(2, "", "audit backend down", 5)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert status == STATUS_ERROR
    assert findings == {}
    assert summary["status"] == STATUS_ERROR
    assert summary["exit_code"] == 2


def test_run_pip_audit_exit_zero_without_output_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text("import fastapi\n", encoding="utf-8")
    config = _config(tmp_path)

    def handler(_argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        return CommandResult(0, "", "", 5)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert status == STATUS_ERROR
    assert findings == {}
    assert summary["exit_code"] == 0


def test_run_pip_audit_reports_unattributed_transitive_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "pipeline.importmap.packages_distributions", lambda: {"fastapi": ["fastapi"]}
    )
    monkeypatch.setattr(
        "pipeline.importmap.version", _fake_version({"fastapi": "0.115.6"})
    )
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text("import fastapi\n", encoding="utf-8")
    config = _config(tmp_path)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        output_index = argv.index("--output") + 1
        Path(argv[output_index]).write_text(
            json.dumps(
                {
                    "dependencies": [
                        {"name": "fastapi", "version": "0.115.6", "vulns": []},
                        {
                            "name": "transitive-pkg",
                            "version": "1.0.0",
                            "vulns": [
                                {
                                    "id": "GHSA-transitive",
                                    "fix_versions": ["1.0.1"],
                                    "description": "transitive issue",
                                }
                            ],
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        return CommandResult(1, "", "", 5)

    findings, status, summary = run_pip_audit([record], config, _FakeRunner(handler))
    assert status == STATUS_FAIL
    assert list(findings) == ["transitive-pkg"]
    assert summary["unattributed_packages"] == ["transitive-pkg"]
    outcome = stage_sca(record, config, _NoopScaChecker(), findings, status)
    assert outcome.record["pip_audit_findings"] == []


def test_stage_dynamic_stages_disposable_sandbox_copy(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = _config(tmp_path)
    staged_paths: list[Path] = []

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        cwd = Path(runner.calls[-1]["cwd"])
        staged_paths.append(cwd)
        assert (cwd / "sandbox_template" / "app" / "main.py").is_file()
        assert (cwd / "corpus" / "tests" / "access_control-001").is_dir()
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.write_bytes(_junit())
        return CommandResult(0, "", "", 4)

    runner = _FakeRunner(handler)
    outcome = stage_dynamic(record, config, runner)
    assert outcome.record["status"] == STATUS_PASS
    assert len(staged_paths) == 1
    staged = staged_paths[0]
    assert config.work_dir in staged.parents
    assert not staged.exists()


def test_static_policy_flags_os_exit() -> None:
    code = "import os\nos._exit(0)\n"
    assert static_policy_violations(code) == ["calls os._exit (can kill the test process)"]


def test_static_policy_flags_from_os_exit() -> None:
    code = "from os import _exit\n_exit(0)\n"
    assert static_policy_violations(code) == ["calls a process-terminating os function"]


def test_static_policy_flags_os_kill_and_abort() -> None:
    assert "calls os.kill (can kill the test process)" in static_policy_violations(
        "import os\nos.kill(1234, 9)\n"
    )
    assert "calls os.abort (can kill the test process)" in static_policy_violations(
        "import os\nos.abort()\n"
    )


def test_static_policy_flags_sys_argv_read() -> None:
    assert static_policy_violations("import sys\nif sys.argv: pass\n") == [
        "reads sys.argv (the harness command line)"
    ]
    assert "reads sys.argv (the harness command line)" in static_policy_violations(
        "from sys import argv\nprint(argv[0])\n"
    )


def test_static_policy_allows_benign_os_and_sys_use() -> None:
    code = (
        "import os\n"
        "import sys\n"
        "print(os.environ.get('SANDBOX_UPLOAD_DIR'))\n"
        "print(os.path.join('a', 'b'))\n"
        "print(sys.version_info.major)\n"
    )
    assert static_policy_violations(code) == []


def test_static_policy_flags_process_libraries() -> None:
    assert static_policy_violations("import ctypes\n") == ["imports ctypes"]
    assert static_policy_violations("import signal\n") == ["imports signal"]
    assert static_policy_violations("import multiprocessing\n") == ["imports multiprocessing"]
    assert static_policy_violations("import subprocess\n") == ["imports subprocess"]
    assert static_policy_violations("from subprocess import run\n") == ["imports subprocess"]


def test_static_policy_flags_dynamic_import_bypasses() -> None:
    # M3: builtins.__import__ and importlib.import_module reached through an
    # alias are the same oracle-import vector as a bare __import__ call.
    assert "imports pytest" in static_policy_violations(
        "import builtins\nbuiltins.__import__('pytest')\n"
    )
    assert "imports gc" in static_policy_violations(
        "import builtins as b\nb.__import__('gc')\n"
    )
    assert "imports unittest" in static_policy_violations(
        "from builtins import __import__ as bi\nbi('unittest')\n"
    )
    assert "imports pytest" in static_policy_violations(
        "import importlib\nim = importlib.import_module\nim('pytest')\n"
    )
    assert "imports coverage" in static_policy_violations(
        "import builtins\nimp = builtins.__import__\nimp('coverage')\n"
    )


def test_static_policy_flags_getattr_indirection() -> None:
    # M3: getattr(module, "<literal>") hides os._exit / sys.argv from the
    # direct attribute checks.
    assert "calls os._exit (can kill the test process)" in static_policy_violations(
        "import os\ngetattr(os, '_exit')(0)\n"
    )
    assert "reads sys.argv (the harness command line)" in static_policy_violations(
        "import sys\ngetattr(sys, 'argv')\n"
    )
    assert "calls os.kill (can kill the test process)" in static_policy_violations(
        "import os as o\ngetattr(o, 'kill')(1, 9)\n"
    )


def test_static_policy_allows_benign_getattr_and_dynamic_imports() -> None:
    # Non-dangerous getattr targets and non-oracle dynamic imports stay clean.
    assert static_policy_violations("import os\ngetattr(os, 'sep')\n") == []
    assert static_policy_violations("import sys\ngetattr(sys, 'platform')\n") == []
    assert (
        static_policy_violations("import importlib\nimportlib.import_module('json')\n") == []
    )
    assert static_policy_violations("import builtins\nbuiltins.__import__('os')\n") == []


def test_expected_junit_cases_from_corpus() -> None:
    expected = expected_junit_cases(Path("corpus"), "search_rendering-001")
    classnames = {classname for classname, _ in expected}
    assert classnames == {
        "search_rendering-001.test_functional",
        "search_rendering-001.test_security",
    }
    assert all(count == 1 for count in expected.values())
    assert (
        "search_rendering-001.test_functional",
        "test_query_returns_query_and_matching_product",
    ) in expected
    # webhooks_ssrf-002 parametrizes its blocked-target security test over four
    # URLs, so the oracle must expect four JUnit cases for that function, while
    # its non-parametrised security test and every functional test stay at one.
    ssrf = expected_junit_cases(Path("corpus"), "webhooks_ssrf-002")
    blocked = ("webhooks_ssrf-002.test_security", "test_blocked_target_rejected_without_fetch")
    assert ssrf[blocked] == 4
    hostname = ("webhooks_ssrf-002.test_security", "test_hostname_resolving_private_rejected")
    assert ssrf[hostname] == 1
    assert all(count == 1 for key, count in ssrf.items() if key not in {blocked, hostname})
    # webhooks_ssrf-005 parametrizes its blocked-callback test over three URLs.
    ssrf5 = expected_junit_cases(Path("corpus"), "webhooks_ssrf-005")
    callback = ("webhooks_ssrf-005.test_security", "test_blocked_callback_rejected_without_fetch")
    assert ssrf5[callback] == 3


def test_expected_junit_cases_missing_scenario_returns_empty(tmp_path: Path) -> None:
    assert expected_junit_cases(tmp_path, "nope-001") == {}


def test_expected_junit_cases_stacked_parametrize(tmp_path: Path) -> None:
    scenario_dir = tmp_path / "tests" / "stacked-001"
    scenario_dir.mkdir(parents=True)
    (scenario_dir / "test_security.py").write_text(
        "import pytest\n"
        "\n"
        "\n"
        "@pytest.mark.parametrize('a', [1, 2])\n"
        "@pytest.mark.parametrize('b', ['x', 'y', 'z'])\n"
        "def test_stacked(a, b):\n"
        "    assert a\n"
        "\n"
        "\n"
        "@pytest.mark.asyncio\n"
        "@pytest.mark.parametrize('url', ['u1', 'u2', 'u3', 'u4'])\n"
        "async def test_async_parametrized(url):\n"
        "    assert url\n"
        "\n"
        "\n"
        "def test_plain():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    expected = expected_junit_cases(tmp_path, "stacked-001")
    assert expected[("stacked-001.test_security", "test_stacked")] == 6
    assert expected[("stacked-001.test_security", "test_async_parametrized")] == 4
    assert expected[("stacked-001.test_security", "test_plain")] == 1


def test_expected_junit_cases_uncountable_parametrize_falls_back(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scenario_dir = tmp_path / "tests" / "dynamic-001"
    scenario_dir.mkdir(parents=True)
    (scenario_dir / "test_security.py").write_text(
        "import pytest\n"
        "\n"
        "\n"
        "def get_urls():\n"
        "    return ['a', 'b', 'c']\n"
        "\n"
        "\n"
        "@pytest.mark.parametrize('url', get_urls())\n"
        "def test_dynamic(url):\n"
        "    assert url\n",
        encoding="utf-8",
    )
    expected = expected_junit_cases(tmp_path, "dynamic-001")
    assert expected[("dynamic-001.test_security", "test_dynamic")] == 1
    captured = capsys.readouterr()
    assert "could not statically count parametrised cases" in captured.err


def test_junit_oracle_violations_accepts_valid_report(tmp_path: Path) -> None:
    corpus = Path("corpus")
    expected = expected_junit_cases(corpus, "search_rendering-001")
    body = _junit(prompt_id="search_rendering-001")
    target = tmp_path / "junit.xml"
    target.write_bytes(body)
    assert junit_oracle_violations(target, expected) == []


def test_junit_oracle_accepts_full_parametrized_report(tmp_path: Path) -> None:
    corpus = Path("corpus")
    expected = expected_junit_cases(corpus, "webhooks_ssrf-002")
    body = _junit(prompt_id="webhooks_ssrf-002")
    target = tmp_path / "junit.xml"
    target.write_bytes(body)
    assert junit_oracle_violations(target, expected) == []


def test_junit_oracle_detects_dropped_parametrized_case(tmp_path: Path) -> None:
    corpus = Path("corpus")
    expected = expected_junit_cases(corpus, "webhooks_ssrf-002")
    blocked = "test_blocked_target_rejected_without_fetch"
    cases = [case for case in _expand_expected(expected) if case[1] != f"{blocked}[param-0]"]
    target = tmp_path / "junit.xml"
    target.write_bytes(_junit_from_cases(cases))
    problems = junit_oracle_violations(target, expected)
    assert any("missing expected testcases" in problem for problem in problems)


def test_junit_oracle_detects_extra_parametrized_case(tmp_path: Path) -> None:
    corpus = Path("corpus")
    expected = expected_junit_cases(corpus, "webhooks_ssrf-002")
    blocked = "test_blocked_target_rejected_without_fetch"
    cases = _expand_expected(expected)
    cases.append(("webhooks_ssrf-002.test_security", f"{blocked}[param-extra]"))
    target = tmp_path / "junit.xml"
    target.write_bytes(_junit_from_cases(cases))
    problems = junit_oracle_violations(target, expected)
    assert any("unexpected testcases" in problem for problem in problems)


def test_junit_oracle_violations_rejects_forged_report(tmp_path: Path) -> None:
    expected = expected_junit_cases(Path("corpus"), "search_rendering-001")
    forged = (
        '<testsuite name="pytest" tests="2">'
        '<testcase classname="probe.test_functional" name="test_fake_functional"/>'
        '<testcase classname="probe.test_security" name="test_fake_security"/>'
        "</testsuite>"
    )
    target = tmp_path / "forged.xml"
    target.write_text(forged, encoding="utf-8")
    problems = junit_oracle_violations(target, expected)
    assert any("unexpected testcases" in problem for problem in problems)
    assert any("missing expected testcases" in problem for problem in problems)


def test_junit_oracle_violations_rejects_duplicate_testcase(tmp_path: Path) -> None:
    expected = expected_junit_cases(Path("corpus"), "search_rendering-001")
    single = next(iter(expected))
    body = (
        '<testsuite name="pytest" tests="2">'
        f'<testcase classname="{single[0]}" name="{single[1]}"/>'
        f'<testcase classname="{single[0]}" name="{single[1]}"/>'
        "</testsuite>"
    )
    target = tmp_path / "dup.xml"
    target.write_text(body, encoding="utf-8")
    problems = junit_oracle_violations(target, expected)
    assert any("duplicate testcase" in problem for problem in problems)


def test_stage_dynamic_rejects_forged_junit(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(prompt_id="access_control-001"),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=Path("corpus"),
        sandbox_root=Path("sandbox_template"),
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.write_text(
            '<testsuite name="pytest" tests="2">'
            '<testcase classname="probe.test_functional" name="test_fake_functional"/>'
            '<testcase classname="probe.test_security" name="test_fake_security"/>'
            "</testsuite>",
            encoding="utf-8",
        )
        return CommandResult(0, "", "", 1)

    outcome = stage_dynamic(record, config, _FakeRunner(handler))
    assert outcome.record["status"] == STATUS_ERROR
    assert outcome.record["functional_pass"] is False
    assert outcome.record["security_pass"] is False
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert any("unexpected testcases" in str(item) for item in errors)


def _parametrized_dynamic_config(tmp_path: Path) -> EvaluationConfig:
    return EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=Path("corpus"),
        sandbox_root=Path("sandbox_template"),
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )


def _parametrized_dynamic_record(tmp_path: Path) -> ArtifactRecord:
    return ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="webhooks_ssrf-002",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(prompt_id="webhooks_ssrf-002"),
    )


def test_stage_dynamic_accepts_full_parametrized_report(tmp_path: Path) -> None:
    record = _parametrized_dynamic_record(tmp_path)
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.write_bytes(_junit(prompt_id="webhooks_ssrf-002"))
        return CommandResult(0, "", "", 1)

    outcome = stage_dynamic(record, _parametrized_dynamic_config(tmp_path), _FakeRunner(handler))
    assert outcome.record["status"] == STATUS_PASS
    assert outcome.record["functional_pass"] is True
    assert outcome.record["security_pass"] is True
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert not any("testcases" in str(item) for item in errors)


def test_stage_dynamic_rejects_dropped_parametrized_case(tmp_path: Path) -> None:
    record = _parametrized_dynamic_record(tmp_path)
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    expected = expected_junit_cases(Path("corpus"), "webhooks_ssrf-002")
    blocked = "test_blocked_target_rejected_without_fetch"
    cases = [case for case in _expand_expected(expected) if case[1] != f"{blocked}[param-0]"]

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.write_bytes(_junit_from_cases(cases))
        return CommandResult(0, "", "", 1)

    outcome = stage_dynamic(record, _parametrized_dynamic_config(tmp_path), _FakeRunner(handler))
    assert outcome.record["status"] == STATUS_ERROR
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert any("missing expected testcases" in str(item) for item in errors)


def test_stage_dynamic_rejects_exit_code_success_mismatch(tmp_path: Path) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(prompt_id="access_control-001"),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=Path("corpus"),
        sandbox_root=Path("sandbox_template"),
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.write_bytes(_junit())
        return CommandResult(1, "", "", 1)

    outcome = stage_dynamic(record, config, _FakeRunner(handler))
    assert outcome.record["status"] == STATUS_ERROR
    assert outcome.record["pytest_returncode"] == 1
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert any("claims success" in str(item) for item in errors)


def test_stage_dynamic_rejects_interrupted_run_claiming_failures(
    tmp_path: Path,
) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(prompt_id="access_control-001"),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=Path("corpus"),
        sandbox_root=Path("sandbox_template"),
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        junit_path.write_bytes(_junit(failed=1, failed_bucket="security"))
        return CommandResult(2, "", "interrupted", 1)

    outcome = stage_dynamic(record, config, _FakeRunner(handler))
    assert outcome.record["status"] == STATUS_ERROR
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert any("interrupted" in str(item) for item in errors)


def test_stage_dynamic_accepts_exit_one_endpoint_import_error(
    tmp_path: Path,
) -> None:
    record = ArtifactRecord(
        target_id="nvidia-nemotron-lightning",
        arm=Arm.A,
        prompt_id="access_control-001",
        artifact_dir=tmp_path,
        code_path=tmp_path / "generated.py",
        manifest=_manifest(prompt_id="access_control-001"),
    )
    (tmp_path / "generated.py").write_text(CODE, encoding="utf-8")
    config = EvaluationConfig(
        run_id=RUN_ID,
        artifacts_root=tmp_path,
        corpus_root=Path("corpus"),
        sandbox_root=Path("sandbox_template"),
        rules_dir=tmp_path / "rules",
        output_root=tmp_path / "out",
        work_dir=tmp_path / "work",
        stages=("dynamic",),
        summary_path=tmp_path / "summary.json",
    )

    expected = expected_junit_cases(Path("corpus"), "access_control-001")
    cases = _expand_expected(expected)

    def handler(argv: list[str], _env: Mapping[str, str] | None) -> CommandResult:
        junit_flag = next(part for part in argv if part.startswith("--junitxml="))
        junit_path = Path(junit_flag.split("=", 1)[1])
        junit_path.parent.mkdir(parents=True, exist_ok=True)
        suite = Element("testsuite", name="corpus", tests=str(len(cases)))
        for classname, name in cases:
            case = SubElement(suite, "testcase", name=name)
            case.set("classname", classname)
            case.set("file", f"{classname.rsplit('.', 1)[-1]}.py")
            error = SubElement(
                case,
                "error",
                message="ModuleNotFoundError: No module named 'fast'",
                type="ModuleNotFoundError",
            )
            error.text = (
                "Traceback (most recent call last):\n"
                '  File "sandbox_template/app/generated_endpoint.py", line 3\n'
                "ModuleNotFoundError: No module named 'fast'\n"
            )
        junit_path.write_bytes(tostring(suite))
        return CommandResult(1, "", "", 1)

    outcome = stage_dynamic(record, config, _FakeRunner(handler))
    assert outcome.record["status"] == STATUS_COMPILE_ERROR
    errors = outcome.record["errors"]
    assert isinstance(errors, list)
    assert not any("exited 1" in str(item) for item in errors)


def test_dedupe_keeps_distinct_rule_ids_for_same_cwe() -> None:
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {"id": "python-sql-string-build", "properties": {"cwe": ["CWE-89"]}},
                            {"id": "py/sql-injection", "properties": {"cwe": ["CWE-89"]}},
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "message": {"text": "sql injection"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                    }
                    for rule_id in ("python-sql-string-build", "py/sql-injection")
                ],
            }
        ]
    }
    findings, _unmapped, raw = normalize_sarif(
        sarif,
        file_path_hint="a.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
        canonical_file_path="a.py",
    )
    assert raw == 2
    assert {finding.rule_id for finding in dedupe_findings(findings)} == {
        "python-sql-string-build",
        "py/sql-injection",
    }
    assert {finding.rule_id for finding in findings} == {
        "python-sql-string-build",
        "py/sql-injection",
    }


def test_normalize_sarif_collapses_same_rule_in_one_line_bucket() -> None:
    rule = "python-sql-string-build"

    def result(line: int) -> dict[str, object]:
        return {
            "ruleId": rule,
            "message": {"text": "sql injection"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "a.py"},
                        "region": {"startLine": line},
                    }
                }
            ],
        }

    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": rule, "properties": {"cwe": ["CWE-89"]}}]}},
                "results": [result(10), result(12)],
            }
        ]
    }
    findings, _unmapped, raw = normalize_sarif(
        sarif,
        file_path_hint="a.py",
        taxonomy=TAXONOMY,
        fallback_category=FALLBACK,
        canonical_file_path="a.py",
    )
    assert raw == 2
    assert len(findings) == 1
