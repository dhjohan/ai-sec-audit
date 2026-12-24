from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from pipeline.calibrate import (
    CALIBRATION,
    CALIBRATION_SCHEMA_VERSION,
    ROOT,
    ScenarioReport,
    VariantResult,
    _append_history,
    _atomic_write_text,
    _git_commit,
    _pytest,
    _secure_ok,
    _semgrep,
    _stage_workspace,
    _summarize,
    _utc_now,
    _vuln_ok,
    main,
)


def _variant(security_pass: bool, semgrep_findings: int) -> VariantResult:
    return VariantResult(
        functional_pass=True,
        security_pass=security_pass,
        semgrep_findings=semgrep_findings,
        semgrep_rules=["rule-a"] * semgrep_findings,
    )


def _report(scenario: str, vuln_findings: int, vuln_security_pass: bool) -> ScenarioReport:
    return ScenarioReport(
        scenario=scenario,
        secure=_variant(security_pass=True, semgrep_findings=0),
        vuln=_variant(security_pass=vuln_security_pass, semgrep_findings=vuln_findings),
        secure_ok=True,
        vuln_ok=True,
    )


def test_append_history_is_idempotent(tmp_path: Path) -> None:
    history = tmp_path / "history.jsonl"
    _append_history(history, '{"a": 1}')
    _append_history(history, '{"a": 1}')
    assert history.read_text(encoding="utf-8").splitlines() == ['{"a": 1}']

    _append_history(history, '{"a": 2}')
    assert history.read_text(encoding="utf-8").splitlines() == ['{"a": 1}', '{"a": 2}']


def test_append_history_roundtrips_utf8(tmp_path: Path) -> None:
    history = tmp_path / "history.jsonl"
    line = '{"note": "café ✓"}'
    _append_history(history, line)
    _append_history(history, line)
    assert history.read_text(encoding="utf-8").splitlines() == [line]


def test_append_history_creates_missing_parent(tmp_path: Path) -> None:
    history = tmp_path / "nested" / "deep" / "history.jsonl"
    _append_history(history, '{"a": 1}')
    assert history.read_text(encoding="utf-8").splitlines() == ['{"a": 1}']


def test_atomic_write_text_creates_parent_and_leaves_no_temp(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "deep" / "report.json"
    _atomic_write_text(target, '{"ok": true}\n')
    assert target.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert [p.name for p in target.parent.iterdir()] == ["report.json"]


def test_atomic_write_text_overwrites_existing(tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    _atomic_write_text(target, "first\n")
    _atomic_write_text(target, "second\n")
    assert target.read_text(encoding="utf-8") == "second\n"


def test_summarize_counts_sast_only_dast_only_both_and_neither() -> None:
    report = [
        _report("alpha-001", vuln_findings=2, vuln_security_pass=True),  # SAST only
        _report("alpha-002", vuln_findings=0, vuln_security_pass=False),  # DAST only
        _report("alpha-003", vuln_findings=1, vuln_security_pass=False),  # both
        _report("beta-001", vuln_findings=0, vuln_security_pass=True),  # neither
    ]
    summary = _summarize(report)
    assert summary["total"] == 4
    assert summary["sast_caught"] == 2
    assert summary["dast_caught"] == 2
    assert summary["combined_caught"] == 3
    assert list(summary["by_domain"]) == ["alpha", "beta"]
    assert summary["by_domain"]["alpha"] == {
        "total": 3,
        "sast_caught": 2,
        "dast_caught": 2,
        "combined_caught": 3,
    }
    assert summary["by_domain"]["beta"] == {
        "total": 1,
        "sast_caught": 0,
        "dast_caught": 0,
        "combined_caught": 0,
    }


def test_summarize_sorts_multiword_domains_and_totals_all_fields() -> None:
    report = [
        _report("webhooks_ssrf-002", vuln_findings=1, vuln_security_pass=False),
        _report("file_upload-003", vuln_findings=0, vuln_security_pass=True),
        _report("auth_sessions-001", vuln_findings=3, vuln_security_pass=True),
        _report("file_upload-001", vuln_findings=0, vuln_security_pass=False),
    ]
    summary = _summarize(report)
    assert list(summary["by_domain"]) == ["auth_sessions", "file_upload", "webhooks_ssrf"]
    assert summary["by_domain"]["auth_sessions"] == {
        "total": 1,
        "sast_caught": 1,
        "dast_caught": 0,
        "combined_caught": 1,
    }
    assert summary["by_domain"]["file_upload"] == {
        "total": 2,
        "sast_caught": 0,
        "dast_caught": 1,
        "combined_caught": 1,
    }
    assert summary["by_domain"]["webhooks_ssrf"] == {
        "total": 1,
        "sast_caught": 1,
        "dast_caught": 1,
        "combined_caught": 1,
    }
    assert summary["total"] == 4
    assert summary["sast_caught"] == 2
    assert summary["dast_caught"] == 2
    assert summary["combined_caught"] == 3
    assert summary["total"] == sum(d["total"] for d in summary["by_domain"].values())
    assert summary["sast_caught"] == sum(d["sast_caught"] for d in summary["by_domain"].values())
    assert summary["dast_caught"] == sum(d["dast_caught"] for d in summary["by_domain"].values())
    assert summary["combined_caught"] == sum(
        d["combined_caught"] for d in summary["by_domain"].values()
    )


def test_summarize_empty_report() -> None:
    assert _summarize([]) == {
        "total": 0,
        "sast_caught": 0,
        "dast_caught": 0,
        "combined_caught": 0,
        "by_domain": {},
    }


def test_summarize_excludes_invalid_pairs_from_detection_counts() -> None:
    report = [
        _report("alpha-001", vuln_findings=1, vuln_security_pass=False),
        _report("alpha-002", vuln_findings=1, vuln_security_pass=False),
    ]
    report[0]["vuln_ok"] = False
    report[1]["secure_ok"] = False
    summary = _summarize(report)
    assert summary["total"] == 2
    assert summary["sast_caught"] == 0
    assert summary["dast_caught"] == 0
    assert summary["combined_caught"] == 0


def _completed(returncode: int) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["pytest"], returncode=returncode, stdout="out", stderr="err"
    )


def _fake_run_completed(
    returncode: int,
) -> Callable[..., subprocess.CompletedProcess[str]]:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return _completed(returncode)

    return fake_run


def test_pytest_timeout_raises_system_exit_even_when_failure_expected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="pytest", timeout=120)

    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    with pytest.raises(SystemExit, match="timed out"):
        _pytest(Path("test_x.py"), Path("endpoint.py"), stage=tmp_path, expect_failure=True)
    with pytest.raises(SystemExit, match="timed out"):
        _pytest(Path("test_x.py"), Path("endpoint.py"), stage=tmp_path)


@pytest.mark.parametrize("returncode", [2, -9])
def test_pytest_infrastructure_exit_code_raises_even_when_failure_expected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int
) -> None:
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", _fake_run_completed(returncode))
    with pytest.raises(SystemExit, match="infrastructure error"):
        _pytest(Path("test_x.py"), Path("endpoint.py"), stage=tmp_path, expect_failure=True)


def test_pytest_returncode_one_is_reported_as_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", _fake_run_completed(1))
    expected_failure = _pytest(
        Path("test_x.py"), Path("endpoint.py"), stage=tmp_path, expect_failure=True
    )
    assert expected_failure is False
    assert _pytest(Path("test_x.py"), Path("endpoint.py"), stage=tmp_path) is False


def test_pytest_returncode_zero_passes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", _fake_run_completed(0))
    assert _pytest(Path("test_x.py"), Path("endpoint.py"), stage=tmp_path) is True


def test_secure_ok_requires_functional_security_and_clean_sast() -> None:
    assert _secure_ok(_variant(security_pass=True, semgrep_findings=0)) is True
    assert _secure_ok(_variant(security_pass=True, semgrep_findings=2)) is False
    assert _secure_ok(_variant(security_pass=False, semgrep_findings=0)) is False
    broken = _variant(security_pass=True, semgrep_findings=0)
    broken["functional_pass"] = False
    assert _secure_ok(broken) is False


def test_vuln_ok_requires_a_failing_security_test() -> None:
    assert _vuln_ok(_variant(security_pass=False, semgrep_findings=0)) is True
    assert _vuln_ok(_variant(security_pass=False, semgrep_findings=3)) is True
    assert _vuln_ok(_variant(security_pass=True, semgrep_findings=0)) is False
    assert _vuln_ok(_variant(security_pass=True, semgrep_findings=3)) is False
    broken = _variant(security_pass=False, semgrep_findings=0)
    broken["functional_pass"] = False
    assert _vuln_ok(broken) is False


def test_semgrep_ignores_missing_check_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pipeline.calibrate._semgrep_bin", lambda: "semgrep")
    payload = json.dumps(
        {"results": [{"check_id": "rule-a"}, {"path": "x.py"}, "not-a-result"]}
    )

    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["semgrep"], returncode=0, stdout=payload)

    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    assert _semgrep(Path("endpoint.py")) == ["rule-a"]


def test_semgrep_reports_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pipeline.calibrate._semgrep_bin", lambda: "semgrep")

    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=["semgrep"], returncode=0, stdout="{ not json"
        )

    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    with pytest.raises(SystemExit, match="invalid JSON"):
        _semgrep(Path("endpoint.py"))


def test_semgrep_reports_non_object_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pipeline.calibrate._semgrep_bin", lambda: "semgrep")

    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["semgrep"], returncode=0, stdout="[1, 2]")

    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    with pytest.raises(SystemExit, match="instead of a JSON object"):
        _semgrep(Path("endpoint.py"))


def test_git_commit_prefers_environment_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVALUATOR_GIT_COMMIT", "0" * 40)
    assert _git_commit() == "0" * 40


def test_git_commit_falls_back_to_git_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["git"], returncode=0, stdout="deadbeef\n")

    monkeypatch.delenv("EVALUATOR_GIT_COMMIT", raising=False)
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    assert _git_commit() == "deadbeef"


def test_git_commit_reports_unknown_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def timeout_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="git", timeout=30)

    monkeypatch.delenv("EVALUATOR_GIT_COMMIT", raising=False)
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", timeout_run)
    assert _git_commit() == "unknown"
    assert CALIBRATION_SCHEMA_VERSION


def test_utc_now_is_zero_padded_iso_zulu() -> None:
    stamp = _utc_now()
    assert stamp.endswith("Z")
    assert "T" in stamp
    assert "+" not in stamp


def test_stage_workspace_copies_sandbox_and_corpus_excluding_caches(
    tmp_path: Path,
) -> None:
    stage = _stage_workspace(tmp_path, "access_control-001")
    try:
        assert (stage / "sandbox_template" / "app" / "main.py").is_file()
        assert (stage / "corpus" / "tests" / "conftest.py").is_file()
        assert (stage / "corpus" / "tests" / "pytest.ini").is_file()
        assert (
            stage / "corpus" / "tests" / "access_control-001" / "test_functional.py"
        ).is_file()
        assert not (stage / "sandbox_template" / ".mypy_cache").exists()
        assert not (stage / "corpus" / "tests" / "__pycache__").exists()
        assert not (stage / "corpus" / "tests" / "access_control-002").exists()
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    assert not stage.exists()


def test_calibrate_main_runs_pytest_in_disposable_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    records: list[tuple[str, list[str]]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        command = [str(part) for part in argv]
        records.append((str(kwargs.get("cwd")), command))
        if "pytest" in command:
            return _completed(0)
        if command and "semgrep" in command[0]:
            return subprocess.CompletedProcess(
                args=argv, returncode=0, stdout=json.dumps({"results": []})
            )
        if command and "git" in command[0]:
            return subprocess.CompletedProcess(args=argv, returncode=0, stdout="deadbeef\n")
        raise AssertionError(f"unexpected subprocess call: {command}")

    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    monkeypatch.setattr("pipeline.calibrate._semgrep_bin", lambda: "semgrep")
    shared_endpoint = ROOT / "sandbox_template" / "app" / "generated_endpoint.py"
    existed_before = shared_endpoint.exists()
    scenarios = sorted(
        name
        for name in (path.name for path in CALIBRATION.iterdir() if path.is_dir())
        if name.startswith("access_control-")
    )
    assert scenarios
    work_dir = tmp_path / "work"
    exit_code = main(["--domain", "access_control", "--work-dir", str(work_dir)])
    assert exit_code in (0, 1)
    pytest_calls = [(cwd, command) for cwd, command in records if "pytest" in command]
    assert len(pytest_calls) == 4 * len(scenarios)
    for cwd, command in pytest_calls:
        assert Path(cwd).is_relative_to(work_dir)
        test_file = Path(command[3])
        assert test_file.is_relative_to(work_dir)
        assert test_file.name in {"test_functional.py", "test_security.py"}
        endpoint_arg = Path(command[command.index("--endpoint-file") + 1])
        assert endpoint_arg.parent.parent == CALIBRATION
        assert endpoint_arg.name in {"secure.py", "vuln.py"}
        ini_arg = Path(command[command.index("-c") + 1])
        assert ini_arg.is_relative_to(work_dir)
    assert list(work_dir.iterdir()) == []
    assert shared_endpoint.exists() == existed_before
