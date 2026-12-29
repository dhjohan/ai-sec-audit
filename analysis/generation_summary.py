"""Deterministic generation summary for a completed artifact run.

Reads the per-artifact manifests under
``<artifacts-root>/<run-id>/<target>/<arm>/<prompt>/manifest.json``,
re-verifies every recorded ``artifact_sha256`` against ``generated.py``, and
writes a machine-readable JSON summary to ``results/generation_summary.json``.
Every aggregate is derived from the manifests with sorted iteration and
``sort_keys=True`` serialization, so identical inputs produce byte-identical
output apart from the documented volatile ``generated_at`` timestamp.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pipeline.generate import GenerationManifest
from pipeline.schemas import sha256_file

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACTS_ROOT = ROOT / "artifacts" / "runs"
DEFAULT_OUTPUT = ROOT / "results" / "generation_summary.json"

SCHEMA_VERSION = "1.0.0"


class GenerationSummaryError(Exception):
    """Raised when a run directory cannot be summarized."""


def _integrity_failure(
    target_id: str, arm: str, prompt_id: str, detail: str
) -> dict[str, str]:
    return {"target_id": target_id, "arm": arm, "prompt_id": prompt_id, "detail": detail}


def build_generation_summary(run_root: Path) -> dict[str, Any]:
    """Summarize one artifact run directory from its manifests.

    Manifests that fail to parse, name a different run, or whose recorded
    artifact hash no longer matches ``generated.py`` are reported under
    ``integrity_failures`` instead of aborting the summary.
    """
    try:
        uuid.UUID(run_root.name)
    except ValueError as error:
        raise GenerationSummaryError(
            f"run directory name is not a UUID: {run_root.name!r}"
        ) from error

    records: list[GenerationManifest] = []
    keys: list[tuple[str, str, str]] = []
    integrity_failures: list[dict[str, str]] = []
    for manifest_path in sorted(run_root.glob("*/*/*/manifest.json")):
        target_dir = manifest_path.parent.parent.parent.name
        arm_dir = manifest_path.parent.parent.name
        prompt_dir = manifest_path.parent.name
        try:
            manifest = GenerationManifest.model_validate_json(
                manifest_path.read_text(encoding="utf-8")
            )
        except (OSError, ValidationError, ValueError) as error:
            integrity_failures.append(
                _integrity_failure(target_dir, arm_dir, prompt_dir, f"invalid manifest: {error}")
            )
            continue
        if str(manifest.run_id) != run_root.name:
            integrity_failures.append(
                _integrity_failure(target_dir, arm_dir, prompt_dir, "run_id mismatch")
            )
            continue
        code_path = manifest_path.parent / "generated.py"
        try:
            digest = sha256_file(code_path)
        except OSError as error:
            integrity_failures.append(
                _integrity_failure(target_dir, arm_dir, prompt_dir, f"unreadable code: {error}")
            )
            continue
        if digest != manifest.artifact.artifact_sha256:
            integrity_failures.append(
                _integrity_failure(target_dir, arm_dir, prompt_dir, "artifact hash mismatch")
            )
            continue
        records.append(manifest)
        keys.append((target_dir, arm_dir, prompt_dir))

    attempts = Counter(str(manifest.attempts) for manifest in records)
    dependencies = Counter(
        name for manifest in records for name in manifest.dependencies
    )
    git_commits = sorted({manifest.git_commit for manifest in records})
    lock_digests = sorted({manifest.versions_lock_sha256 for manifest in records})
    image_digests = sorted({manifest.docker_image_digest for manifest in records})

    targets: dict[str, Any] = {}
    for (target_dir, arm_dir, _prompt_dir), manifest in zip(keys, records, strict=True):
        entry = targets.setdefault(
            target_dir,
            {
                "artifacts": 0,
                "providers": set(),
                "models": set(),
                "by_arm": {},
            },
        )
        entry["artifacts"] += 1
        entry["providers"].add(manifest.prompt.provider)
        entry["models"].add(manifest.prompt.model_id)
        arm_entry = entry["by_arm"].setdefault(
            arm_dir, {"artifacts": 0, "attempts_first_try": 0}
        )
        arm_entry["artifacts"] += 1
        if manifest.attempts == 1:
            arm_entry["attempts_first_try"] += 1
    for entry in targets.values():
        entry["providers"] = sorted(entry["providers"])
        entry["models"] = sorted(entry["models"])
        entry["by_arm"] = {
            arm: entry["by_arm"][arm] for arm in sorted(entry["by_arm"])
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_root.name,
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "git_commits": git_commits,
        "versions_lock_sha256": lock_digests,
        "docker_image_digests": image_digests,
        "totals": {
            "artifacts": len(records),
            "integrity_failures": len(integrity_failures),
            "attempts": {key: attempts[key] for key in sorted(attempts)},
            "dependencies": {key: dependencies[key] for key in sorted(dependencies)},
        },
        "targets": {key: targets[key] for key in sorted(targets)},
        "integrity_failures": integrity_failures,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize a generated artifact run from its manifests."
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--artifacts-root", type=Path, default=DEFAULT_ARTIFACTS_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    run_root = args.artifacts_root / args.run_id
    if not run_root.is_dir():
        print(f"run directory not found: {run_root}", file=sys.stderr)
        return 2
    try:
        summary = build_generation_summary(run_root)
    except GenerationSummaryError as error:
        print(f"invalid run: {error}", file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())