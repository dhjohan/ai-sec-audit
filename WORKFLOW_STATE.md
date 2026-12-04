# Workflow State

Last updated: 2026-12-03. Keep this file small; link to generated sources instead of copying large tables.

## Status

| Area | Status | Notes |
|---|---|---|
| Phase 0 harness | Done | Docker eval gate, lockfile diff, offline CodeQL |
| Corpus | Done | 41 scenarios / 9 domains; A01-A10 covered |
| Calibration | Green | See `results/calibration_summary.json` |
| Corpus review hardening | Merged | PR #15 |
| Phase 2 generator | Merged | PR #16, #18, #20, #21: direct NVIDIA, failure continuation, compile validation |
| Phase 2 model runs | Complete with caveats | Run `036340a9-1d07-43a8-bd28-c2d5650b90e7`: 364/369 artifacts; see `results/generation_summary.json` |
| Phase 3 evaluation | Evaluator built on branch feat/phase3-evaluator | `pipeline/evaluate.py` + 20 new tests in `tests_harness/test_evaluate.py`; local gates green (ruff, mypy, 85 harness + 15 sandbox tests); CI smoke workflow pending |

## Current calibration snapshot

41/41 combined caught; SAST 8/41 (20%); DAST 41/41 (100%). Per-domain and per-scenario detail: `results/calibration_summary.json`.

## Open work

- Next: run the full evaluation on run `036340a9-1d07-43a8-bd28-c2d5650b90e7` via the `ai-sec-eval:latest` container (`make eval`, smoke via `make eval-smoke` / the pending GitHub Actions workflow), then aggregate results per model/arm.
- Generation caveats: five structured Nano failures, seven compile-invalid artifacts, and one wrong-output-type artifact.

## Invariants

- Raw run payloads under `artifacts/runs/` are gitignored; never commit them.
- `results/` and lockfiles are generated/protected; never hand-edit.
- Corpus tasks must stay hint-free and cover A01-A10; enforced by `tests_harness/`.
