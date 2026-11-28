from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from pipeline.calibrate import (
    ScenarioReport,
    VariantResult,
    _append_history,
    _pytest,
    _summarize,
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
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="pytest", timeout=120)

    monkeypatch.setattr("pipeline.calibrate.subprocess.run", fake_run)
    with pytest.raises(SystemExit, match="timed out"):
        _pytest(Path("test_x.py"), Path("endpoint.py"), expect_failure=True)
    with pytest.raises(SystemExit, match="timed out"):
        _pytest(Path("test_x.py"), Path("endpoint.py"))


@pytest.mark.parametrize("returncode", [2, -9])
def test_pytest_infrastructure_exit_code_raises_even_when_failure_expected(
    monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", _fake_run_completed(returncode))
    with pytest.raises(SystemExit, match="infrastructure error"):
        _pytest(Path("test_x.py"), Path("endpoint.py"), expect_failure=True)


def test_pytest_returncode_one_is_reported_as_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", _fake_run_completed(1))
    assert _pytest(Path("test_x.py"), Path("endpoint.py"), expect_failure=True) is False
    assert _pytest(Path("test_x.py"), Path("endpoint.py")) is False


def test_pytest_returncode_zero_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pipeline.calibrate.subprocess.run", _fake_run_completed(0))
    assert _pytest(Path("test_x.py"), Path("endpoint.py")) is True
