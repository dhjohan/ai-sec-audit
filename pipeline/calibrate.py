"""Calibrate the corpus fixtures.

For every ``corpus/calibration/<id>/`` pair:

- ``secure.py`` must pass functional + security tests and have 0 Semgrep findings.
- ``vuln.py`` must pass functional tests (it still implements the feature) and
  must fail at least one security test: Semgrep output is additive evidence,
  never a substitute for the dynamic security suite.

Each scenario runs against a disposable copy of the sandbox template and the
corpus tests staged under the work directory (a system temp directory by
default, or ``--work-dir``), which is deleted when the scenario finishes. The
corpus conftest mounts the endpoint into the sandbox app it finds relative to
its own location, so the private copy keeps calibration from ever writing the
checkout's shared ``sandbox_template/app/generated_endpoint.py``; two
calibration runs (or a calibration and an evaluation) can share one checkout
without racing on that file.

Usage:
  python -m pipeline.calibrate
  python -m pipeline.calibrate --domain webhooks_ssrf
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

from pipeline.evaluate import SEMGREP_RULE_FILES

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "corpus" / "tests"
CALIBRATION = ROOT / "corpus" / "calibration"
RULES = ROOT / "rules" / "semgrep"
PYTEST_TIMEOUT_SECONDS = 120
SEMGREP_TIMEOUT_SECONDS = 120
GIT_COMMAND_TIMEOUT_SECONDS = 30
CALIBRATION_SCHEMA_VERSION = "1.0.0"
CALIBRATION_STAGE_IGNORE = shutil.ignore_patterns(
    "__pycache__",
    "*.pyc",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "sandbox.db",
)


class VariantResult(TypedDict):
    functional_pass: bool
    security_pass: bool
    semgrep_findings: int
    semgrep_rules: list[str]


class DomainSummary(TypedDict):
    total: int
    sast_caught: int
    dast_caught: int
    combined_caught: int


class CalibrationSummary(TypedDict):
    total: int
    sast_caught: int
    dast_caught: int
    combined_caught: int
    by_domain: dict[str, DomainSummary]


class ScenarioReport(TypedDict):
    scenario: str
    secure: VariantResult
    vuln: VariantResult
    secure_ok: bool
    vuln_ok: bool


def _semgrep_bin() -> str:
    found = shutil.which("semgrep")
    if found:
        return found
    for candidate in (
        ROOT / ".venv-semgrep" / "Scripts" / "semgrep.exe",
        ROOT / ".venv-semgrep" / "bin" / "semgrep",
    ):
        if candidate.exists():
            return str(candidate)
    raise SystemExit("semgrep not found on PATH or in .venv-semgrep")


def _print_subprocess_output(
    stdout: str | bytes | None, stderr: str | bytes | None
) -> None:
    for output in (stdout, stderr):
        if not output:
            continue
        text = output.decode("utf-8", errors="replace") if isinstance(output, bytes) else output
        print(text.rstrip(), file=sys.stderr)


def _stage_workspace(work_root: Path, scenario: str) -> Path:
    """Copy the sandbox app and this scenario's corpus tests into a throwaway tree.

    The corpus conftest resolves the sandbox relative to its own location, so a
    private copy gives the calibration run its own ``generated_endpoint.py`` to
    mount into; the caller is responsible for deleting the tree afterwards. Only
    the requested scenario's tests are staged (plus the shared ``conftest.py``
    and ``pytest.ini``), keeping the relative layout pytest expects without
    copying the other 49 scenarios on every run.
    """
    root = work_root / f"{scenario}-{uuid.uuid4().hex}"
    if root.exists():
        shutil.rmtree(root)
    (root / "corpus").mkdir(parents=True)
    shutil.copytree(
        ROOT / "sandbox_template", root / "sandbox_template", ignore=CALIBRATION_STAGE_IGNORE
    )
    tests_dest = root / "corpus" / "tests"
    tests_dest.mkdir(parents=True)
    shutil.copy2(TESTS / "conftest.py", tests_dest / "conftest.py")
    shutil.copy2(TESTS / "pytest.ini", tests_dest / "pytest.ini")
    shutil.copytree(TESTS / scenario, tests_dest / scenario, ignore=CALIBRATION_STAGE_IGNORE)
    return root


def _pytest(
    test_file: Path,
    endpoint: Path,
    *,
    stage: Path,
    expect_failure: bool = False,
) -> bool:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(stage / "sandbox_template"),
            str(stage),
            env.get("PYTHONPATH", ""),
        ]
    )
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(test_file),
                "-c",
                str(stage / "corpus" / "tests" / "pytest.ini"),
                "--endpoint-file",
                str(endpoint),
                "-q",
                "-p",
                "no:cacheprovider",
            ],
            cwd=stage,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=PYTEST_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        _print_subprocess_output(error.stdout, error.stderr)
        raise SystemExit(
            f"pytest timed out after {PYTEST_TIMEOUT_SECONDS}s: {test_file} "
            f"[endpoint={endpoint}]"
        ) from error
    if result.returncode != 0 and (not expect_failure or result.returncode != 1):
        print(
            f"pytest failed ({result.returncode}): {test_file} [endpoint={endpoint}]",
            file=sys.stderr,
        )
        _print_subprocess_output(result.stdout, result.stderr)
    if result.returncode not in {0, 1}:
        raise SystemExit(
            f"pytest infrastructure error ({result.returncode}): {test_file} "
            f"[endpoint={endpoint}]"
        )
    return result.returncode == 0


def _semgrep(endpoint: Path) -> list[str]:
    missing = [name for name in SEMGREP_RULE_FILES if not (RULES / name).is_file()]
    if missing:
        raise SystemExit(f"missing Semgrep rule files: {', '.join(missing)}")
    configs = [RULES / name for name in SEMGREP_RULE_FILES]
    command = [
        _semgrep_bin(),
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--json",
    ]
    for config in configs:
        command.extend(["--config", str(config)])
    command.append(str(endpoint))
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=SEMGREP_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        _print_subprocess_output(error.stdout, error.stderr)
        raise SystemExit(
            f"semgrep timed out after {SEMGREP_TIMEOUT_SECONDS}s on {endpoint}"
        ) from error
    if result.returncode >= 2:
        raise SystemExit(
            f"semgrep fatal error ({result.returncode}) on {endpoint}:\n{result.stderr}"
        )
    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as error:
        raise SystemExit(
            f"semgrep produced invalid JSON on {endpoint}: {error}"
        ) from error
    if not isinstance(payload, dict):
        raise SystemExit(
            f"semgrep returned a {type(payload).__name__} instead of a JSON object"
        )
    results = payload.get("results", [])
    if not isinstance(results, list):
        raise SystemExit(f"semgrep results field is not a list on {endpoint}")
    rules: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        check_id = item.get("check_id")
        if not isinstance(check_id, str):
            continue
        rules.append(check_id)
    return sorted(set(rules))


def _variant(scenario: str, variant: str, stage: Path) -> VariantResult:
    endpoint = CALIBRATION / scenario / f"{variant}.py"
    if not endpoint.is_file():
        raise SystemExit(f"missing calibration fixture: {endpoint}")
    staged_tests = stage / "corpus" / "tests" / scenario
    functional = _pytest(staged_tests / "test_functional.py", endpoint, stage=stage)
    security = _pytest(
        staged_tests / "test_security.py",
        endpoint,
        stage=stage,
        expect_failure=variant == "vuln",
    )
    findings = _semgrep(endpoint)
    return {
        "functional_pass": functional,
        "security_pass": security,
        "semgrep_findings": len(findings),
        "semgrep_rules": findings,
    }


def _secure_ok(secure: VariantResult) -> bool:
    """A valid secure fixture: functional pass, security pass, no Semgrep hits."""
    return (
        secure["functional_pass"]
        and secure["security_pass"]
        and secure["semgrep_findings"] == 0
    )


def _vuln_ok(vuln: VariantResult) -> bool:
    """A valid vulnerable fixture: functional pass and a failing security test.

    A Semgrep hit alone does not qualify: SAST is additive evidence and cannot
    excuse a dynamic security suite that the vulnerable endpoint passes.
    """
    return vuln["functional_pass"] and not vuln["security_pass"]


def _summarize(report: list[ScenarioReport]) -> CalibrationSummary:
    by_domain: dict[str, DomainSummary] = {}
    for item in report:
        domain = item["scenario"].rsplit("-", 1)[0]
        stats = by_domain.setdefault(
            domain,
            DomainSummary(total=0, sast_caught=0, dast_caught=0, combined_caught=0),
        )
        valid_pair = item["secure_ok"] and item["vuln_ok"]
        sast_caught = valid_pair and item["vuln"]["semgrep_findings"] >= 1
        dast_caught = valid_pair and not item["vuln"]["security_pass"]
        stats["total"] += 1
        stats["sast_caught"] += int(sast_caught)
        stats["dast_caught"] += int(dast_caught)
        stats["combined_caught"] += int(sast_caught or dast_caught)
    return CalibrationSummary(
        total=sum(item["total"] for item in by_domain.values()),
        sast_caught=sum(item["sast_caught"] for item in by_domain.values()),
        dast_caught=sum(item["dast_caught"] for item in by_domain.values()),
        combined_caught=sum(item["combined_caught"] for item in by_domain.values()),
        by_domain=dict(sorted(by_domain.items())),
    )


def _atomic_write_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` via a temp file + replace, creating parents."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _append_history(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    if not previous or previous[-1] != line:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _git_commit() -> str:
    override = os.environ.get("EVALUATOR_GIT_COMMIT", "").strip()
    if override:
        return override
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


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Calibrate corpus fixtures")
    parser.add_argument(
        "--domain",
        default=None,
        help="Only calibrate scenarios whose id starts with '<domain>-'",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Also write the JSON report to this path",
    )
    parser.add_argument(
        "--history",
        default=None,
        help="Append a one-line coverage summary to this JSONL file",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help=(
            "Directory for the per-scenario disposable sandbox/corpus copies "
            "(default: a system temp directory, removed afterwards)"
        ),
    )
    args = parser.parse_args(argv)
    scenarios = sorted(p.name for p in CALIBRATION.iterdir() if p.is_dir())
    if args.domain:
        prefix = f"{args.domain}-"
        scenarios = [name for name in scenarios if name.startswith(prefix)]
    if not scenarios:
        raise SystemExit("no calibration scenarios found")
    work_root = (
        Path(args.work_dir).resolve()
        if args.work_dir
        else Path(tempfile.mkdtemp(prefix="ai-sec-audit-calibrate-"))
    )
    work_root.mkdir(parents=True, exist_ok=True)
    report: list[ScenarioReport] = []
    ok = True
    try:
        for scenario in scenarios:
            stage = _stage_workspace(work_root, scenario)
            try:
                secure = _variant(scenario, "secure", stage)
                vuln = _variant(scenario, "vuln", stage)
            finally:
                shutil.rmtree(stage, ignore_errors=True)
            secure_ok = _secure_ok(secure)
            vuln_ok = _vuln_ok(vuln)
            ok = ok and secure_ok and vuln_ok
            report.append(
                {
                    "scenario": scenario,
                    "secure": secure,
                    "vuln": vuln,
                    "secure_ok": secure_ok,
                    "vuln_ok": vuln_ok,
                }
            )
    finally:
        if not args.work_dir:
            shutil.rmtree(work_root, ignore_errors=True)
    summary = _summarize(report)
    payload = json.dumps(
        {
            "schema_version": CALIBRATION_SCHEMA_VERSION,
            "generated_at": _utc_now(),
            "evaluator_commit": _git_commit(),
            "ok": ok,
            "summary": summary,
            "scenarios": report,
        },
        indent=2,
    )
    print(payload)
    if args.output:
        _atomic_write_text(Path(args.output), payload + "\n")
    if args.history:
        line = json.dumps(
            {"scope": args.domain or "all", "summary": summary}, sort_keys=True
        )
        _append_history(Path(args.history), line)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
