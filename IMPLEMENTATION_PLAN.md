# Implementation Plan

Phased delivery plan for `ai-sec-audit`, reconstructed from the merged PR
history and current workflow state. Status reflects `main` at 2026-12-31;
in-flight work is called out under "Open". Detailed run history
lives in `WORKFLOW_STATE.md`; see `ARCHITECTURE.md` for the steady-state
design and `METHODOLOGY.md` for measurement methodology.

## Phase 0 — Harness and gates — DONE

- Docker eval image (`docker/Dockerfile.eval`): digest-pinned `python:3.12-slim`,
  SHA256-verified CodeQL 2.27.6, pinned `codeql/python-queries@1.7.2` pack,
  Semgrep 1.187.0 + pip-audit 2.8.0 in an isolated venv.
- `make test` (`--network=none`, read-only root, dropped caps),
  `make eval-smoke`, `make codeql-offline`, `make lock-env`.
- `versions.lock.json` records tool versions; CI recompiles the Linux lockfile
  and diffs it; Versions Drift workflow compares Dockerfile pins.

## Phase 1 — Corpus — DONE

- 50 scenarios across 10 domains; every OWASP Top 10:2025 category covered.
- Hint-free `task`/`title`; per-scenario `secure.py`/`vuln.py` fixtures;
  functional + security tests per scenario; CWE→OWASP mapping in
  `taxonomies/cwe_owasp_2025.json`.
- Calibration gate: 50/50 combined caught (SAST 10/50, DAST 50/50) — see
  `results/calibration_summary.json`.

## Phase 2 — Generation — DONE

- `pipeline/generate.py`: direct NVIDIA NIM backend plus OpenAI/Anthropic/
  Ollama/LiteLLM/OpenCode targets (all disabled by default in
  `config/models.yaml`); deterministic retry/backoff; `--pilot`,
  `--continue-on-error`; atomic artifact writes with sha256 manifests.
- Prompt-manifest fix after the first full run (compile_error 79.9% → 22.2%
  on pilot): the corpus now documents the real sandbox API surface.
- Four NVIDIA NIM targets evaluated (minimax-m3-flash, nemotron-3-nano,
  nemotron-3-ultra, nemotron-3-lightning); run `2dfba328-…`: 540 rows
  (126 pass / 262 fail / 100 compile_error / 52 missing).
- Provenance for the 600-artifact run `932e2afc-…` (manifest-derived counts,
  attempts, models, integrity) is rendered by `analysis/generation_summary.py`
  into `results/generation_summary.json`.

## Phase 3 — Evaluation — DONE (harness), ongoing (runs)

- `pipeline/evaluate.py`: four stages — dynamic (per-artifact disposable
  sandbox copy, JUnit evidence, route-shadowing check), semgrep (vendored
  rules, `--network=none`), sca (`pipeline/importmap.py`, pinned pip-audit,
  `skipped_uninstalled`, `unattributed_packages`), codeql (per-(target, arm)
  databases, pinned suite spec).
- Statuses: `pass` / `fail` / `compile_error` / `missing` / `error` /
  `not_run`; record ids are uuid5 content digests.
- `analysis/report.py` + `analysis/compare_runs.py` render summaries and
  before/after comparisons (`results/run_comparison.md`).
- CI: `Phase 3 Evaluate` (smoke) on every push; `phase3-full` dispatchable
  workflow for full runs from a zipped artifacts release asset.

## Phase 4 — Measurement-integrity remediation — DONE (merged)

- Audit PRs #55–#66: action SHA pins, pip-audit exit-code handling,
  security-gate e2e test, oracle-tamper detection (dynamic + static screen),
  empty-artifact handling, comparison verdict consistency, taxonomy totals.
- Audit remediation PRs #69–#72 (merged 2026-12-17/18): SCA correctness,
  static-oracle-policy bypass fixes, finding normalization/reporting, sandbox
  baseline hardening (422 redaction, IntegrityError→409, fail-closed
  SECRET_KEY, dummy-hash login), eval runtime isolation, packaging cleanup,
  review follow-ups (pip-audit staleness, `unattributed_packages`,
  `static_policy_violations` ownership rewrite).

## Phase 5 — Audit-phase-4 hardening — DONE (merged)

- PR #73 (`fix/audit-phase4-m7`, merged 2026-12-22 as `540ff85`): dynamic-oracle
  hardening (expected test ids derived from the corpus suite AST,
  parametrize-aware; exit-code cross-check; artifact forced to `error` on
  inconsistency), static screen additions (`os._exit`/`os.kill`/`ctypes`/
  `signal`/`multiprocessing`, `sys.argv`), per-tool dedupe docs, L2/L3/L6
  evaluator fixes, `make clean` evidence preservation, harness 370 tests.
- Verified: ruff/mypy clean, 370 harness + 65 sandbox tests, full-corpus
  calibration 50/50 (SAST 10/50, DAST 50/50). CI green on the merged branch:
  Docker eval gate (`make test`), Phase 3 offline smoke (`make eval-smoke`),
  and offline CodeQL (`make codeql-offline`) all pass. The 600-row regeneration
  is recorded in Phase 6.

## Phase 6 — 600-row evaluation — DONE (2026-12-29)

- Four-target 50-scenario regeneration (run `932e2afc-9a53-5c78-8dc6-127b51616f06`, 600 artifacts) evaluated via `phase3-full` (clean re-evaluation on evaluator `edda84b`, 2026-12-29): 153 pass / 418 fail / 29 compile_error / 0 missing / 0 error; aggregate in `results/evaluation_summary.json`, comparison vs `2dfba328-…` in `results/run_comparison.md`.
- Target swaps for provider availability: `nvidia-nemotron-ultra` runs `nemotron-3.5-super-vl-120b-a12b`; fourth target is `poolside/laguna-xs-2.1`. Follow-up evaluator fix `277c090` accepts `compile_error` on pytest exit 1. The `business_logic-005` concurrency test was timing-flaky (L22); PR #89 made its oracle deterministic (engine-level rendezvous barrier), correcting three false-negative passes.
- pip-audit SCA fixed for the eval container (PR #86 cache dir, PR #91 exec-capable tmpdir): `pip_audit_status` is now `fail` (audit completes, real findings) instead of `error`.

## Phase F — Hash-pinned sandbox lock + fresh 600-row generation — DONE (2026-12-31)

- Four dep bumps (python-multipart 0.0.31, PyJWT 2.15.0, Jinja2 3.1.6, python-dotenv 1.2.2; pytest 9 deferred — stack pinned at 8.3) folded into the same lock work as PR #94: `--require-hashes` in both Dockerfiles, `--generate-hashes` + `uv==0.13.10 --exclude-newer 2026-11-26` in the CI lockfile job, lock regenerated with hashes (digest `01c8e1c8`), hash-pinned format documented in the sandbox API manifest, Dependabot PRs #76-#80 and #84 closed as superseded.
- Fresh 600-artifact generation: run `cb4d0017-e2c5-53f8-90dd-7f4e01bd7696` (commit `5bd5d81`), attempt history 552x1 / 44x2 / 4x3, 0 integrity failures, release asset `artifacts-cb4d0017-…` (sha256 `e9f8995c…`).
- Clean evaluation via `phase3-full` run `52868543506` on evaluator `5bd5d81`: **141 pass / 410 fail / 49 compile_error / 0 missing / 0 error** (229 functional, 201 security), 0 integrity failures, supply_chain 18 pass / 41 fail / 1 compile_error with no lock-parser regressions, business_logic-005 deterministic (12/12 fail), pip-audit SCA completing with real findings (10 deps audited, 1 vulnerable). Per-target joint pass: lightning 0.167, nano 0.073, ultra 0.353, poolside 0.347. Naive arm (A) leads (A/B/C joint 55/49/37); the review pass underperforms for this generation.
- `results/` now holds the Phase F record (canonical); run `932e2afc` is preserved in git history. `results/run_comparison.md` compares the new run vs `932e2afc`; `results/evaluation_report.md` regenerated. A fresh generation is the only way to refresh the record if the corpus, models, or the lock drift.

## Open work

1. None scheduled. Deferred: pytest 9 dev-dependency bump (AGENTS.md stack pins 8.3); documented in PR #78 closure.

## Standing risks

- Dynamic evaluation is in-process isolation, not an OS boundary; the hard
  network boundary is the `--network=none` container gates.
- pip-audit resolves transitive dependencies at audit time (not pinned);
  transitive findings are reported as `unattributed_packages`, not per-artifact.
- `make eval` keeps bridge networking for SCA/PyPI by design — do not
  "fix" it to `--network=none`.
