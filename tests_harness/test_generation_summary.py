from __future__ import annotations

import json
import uuid
from pathlib import Path

from analysis.generation_summary import build_generation_summary, main
from pipeline.schemas import sha256_file


def _write_artifact(
    run_root: Path,
    run_id: str,
    target: str,
    arm: str,
    prompt: str,
    code: str,
    *,
    attempts: int = 1,
    model: str | None = None,
) -> None:
    artifact_dir = run_root / target / arm / prompt
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "generated.py").write_text(code, encoding="utf-8")
    digest = sha256_file(artifact_dir / "generated.py")
    manifest = {
        "run_id": run_id,
        "timestamp": "2026-12-28T00:00:00.000000Z",
        "git_commit": "0" * 40,
        "docker_image_digest": "unknown",
        "versions_lock_sha256": "l" * 64,
        "prompt": {
            "prompt_id": prompt,
            "prompt_sha256": "p" * 64,
            "arm": arm,
            "provider": "nvidia",
            "model_id": model or f"model/{target}",
            "model_api_fingerprint": "f" * 64,
            "temperature": 0.0,
            "max_tokens": 4096,
            "system_prompt_sha256": None,
            "user_prompt_sha256": "u" * 64,
        },
        "artifact": {
            "artifact_sha256": digest,
            "artifact_path": f"artifacts/runs/{run_id}/{target}/{arm}/{prompt}/generated.py",
            "language": "python",
            "findings": [],
            "semgrep_duration_ms": 0,
            "codeql_duration_ms": 0,
            "pip_audit_duration_ms": 0,
            "pytest_duration_ms": 0,
            "functional_pass": False,
            "security_pass": False,
            "joint_pass": False,
            "status": "generated",
        },
        "total_duration_ms": 10,
        "dependencies": ["fastapi", "pydantic"],
        "requested_imports": ["fastapi"],
        "raw_response_path": f"artifacts/runs/{run_id}/{target}/{arm}/{prompt}/response.txt",
        "attempts": attempts,
        "parent_artifact_sha256": None,
    }
    (artifact_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_build_generation_summary_counts_targets_and_attempts(
    tmp_path: Path,
) -> None:
    run_id = str(uuid.uuid4())
    run_root = tmp_path / run_id
    _write_artifact(run_root, run_id, "target-a", "A", "scenario-001", "x = 1\n")
    _write_artifact(
        run_root, run_id, "target-a", "A", "scenario-002", "y = 2\n", attempts=2
    )
    _write_artifact(
        run_root, run_id, "target-b", "B", "scenario-001", "z = 3\n", model="other/model"
    )
    summary = build_generation_summary(run_root)
    assert summary["schema_version"] == "1.0.0"
    assert summary["run_id"] == run_id
    assert summary["totals"]["artifacts"] == 3
    assert summary["totals"]["integrity_failures"] == 0
    assert summary["totals"]["attempts"] == {"1": 2, "2": 1}
    assert summary["totals"]["dependencies"] == {"fastapi": 3, "pydantic": 3}
    assert list(summary["targets"]) == ["target-a", "target-b"]
    target_a = summary["targets"]["target-a"]
    assert target_a["artifacts"] == 2
    assert target_a["models"] == ["model/target-a"]
    assert target_a["by_arm"] == {"A": {"artifacts": 2, "attempts_first_try": 1}}
    assert (
        summary["targets"]["target-b"]["by_arm"]
        == {"B": {"artifacts": 1, "attempts_first_try": 1}}
    )
    assert summary["integrity_failures"] == []


def test_generation_summary_is_deterministic_apart_from_timestamp(
    tmp_path: Path,
) -> None:
    run_id = str(uuid.uuid4())
    run_root = tmp_path / run_id
    _write_artifact(run_root, run_id, "target-a", "A", "scenario-001", "x = 1\n")
    first = build_generation_summary(run_root)
    second = build_generation_summary(run_root)
    first.pop("generated_at")
    second.pop("generated_at")
    assert first == second


def test_generation_summary_records_hash_mismatch(tmp_path: Path) -> None:
    run_id = str(uuid.uuid4())
    run_root = tmp_path / run_id
    _write_artifact(run_root, run_id, "target-a", "A", "scenario-001", "x = 1\n")
    _write_artifact(run_root, run_id, "target-a", "A", "scenario-002", "y = 2\n")
    (run_root / "target-a" / "A" / "scenario-002" / "generated.py").write_text(
        "tampered\n", encoding="utf-8"
    )
    summary = build_generation_summary(run_root)
    assert summary["totals"]["artifacts"] == 1
    assert summary["totals"]["integrity_failures"] == 1
    failure = summary["integrity_failures"][0]
    assert failure["prompt_id"] == "scenario-002"
    assert failure["detail"] == "artifact hash mismatch"


def test_main_writes_summary_and_rejects_bad_run_dirs(tmp_path: Path) -> None:
    run_id = str(uuid.uuid4())
    run_root = tmp_path / run_id
    _write_artifact(run_root, run_id, "target-a", "A", "scenario-001", "x = 1\n")
    output = tmp_path / "results" / "generation_summary.json"
    assert (
        main(
            [
                "--run-id",
                run_id,
                "--artifacts-root",
                str(tmp_path),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["run_id"] == run_id
    assert output.read_text(encoding="utf-8").endswith("\n")
    missing = tmp_path / str(uuid.uuid4())
    assert (
        main(
            [
                "--run-id",
                missing.name,
                "--artifacts-root",
                str(tmp_path),
                "--output",
                str(output),
            ]
        )
        == 2
    )
    bad = tmp_path / "not-a-uuid"
    bad.mkdir()
    assert (
        main(
            [
                "--run-id",
                "not-a-uuid",
                "--artifacts-root",
                str(tmp_path),
                "--output",
                str(output),
            ]
        )
        == 2
    )