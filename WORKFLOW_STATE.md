# Workflow State

Last updated: 2026-12-31. Keep this file small; link to generated sources instead of copying large tables. See `ARCHITECTURE.md` for stack/layout/schema/invariants and `IMPLEMENTATION_PLAN.md` for the phased plan and open work.

## Status

| Area | Status | Notes |
|---|---|---|
| Phase 0 harness | Done | Docker eval gate, lockfile diff, offline CodeQL |
| Corpus | Done | 50 scenarios / 10 domains; A01-A10 covered |
| Calibration | Green | See `results/calibration_summary.json` |
| Corpus review hardening | Merged | PR #15 |
| Phase 2 generator | Merged | PR #16, #18, #20, #21: direct NVIDIA, failure continuation, compile validation |
| Phase 2 model runs | Complete | Run `cb4d0017-e2c5-53f8-90dd-7f4e01bd7696` (Phase F, hash-pinned lock): 600/600 artifacts (four targets × three arms × 50 scenarios); provenance rendered by `analysis/generation_summary.py` into `results/generation_summary.json` (0 integrity failures, attempts 552×1 / 44×2 / 4×3) |
| Phase 3 evaluator | Merged | PR #25: `pipeline/evaluate.py` (dynamic/semgrep/sca/codeql), `make eval`, `Phase 3 Evaluate` CI smoke |
| Phase 3 evaluation run | Complete | Run `cb4d0017-e2c5-53f8-90dd-7f4e01bd7696` (four targets, 50-scenario corpus, evaluator commit `5bd5d81`): 600 rows, 141 pass / 410 fail / 49 compile_error / 0 missing / 0 error; aggregate in `results/evaluation_summary.json`, comparison vs `932e2afc-…` in `results/run_comparison.md` |
| Measurement-integrity fixes | Merged | Audit PRs #55-#66: action SHA pins, pip-audit findings kept on nonzero exit, security-gate e2e test, oracle-tamper detection (dynamic + static screen), empty artifact dirs -> missing, comparison verdict consistency, taxonomy totals |
| Measurement audit remediation | Merged | Audit remediation merged via PRs #69-#72 (stacked branches, 2026-12-17); see 2026-12-17 and 2026-12-18 |
| Phase 4 audit remediation | Merged | PR #73 (`fix/audit-phase4-m7`, merged 2026-12-22 as `540ff85`; reconciled with `origin/main` at d2c4519): oracle/fixture gaps, `make clean` evidence exclusion, dynamic-oracle hardening, L2/L3; docs PR #74 (`c777dca`); see 2026-12-20/21 |

## 2026-12-05

Phase 3 full evaluation executed (workflow `Phase 3 Full Evaluation`, run 47465434591, evaluator commit `938781c`): 369 evaluation rows, `pass` 12 / `fail` 57 / `compile_error` 295 / `missing` 5, semgrep findings 17 (raw 17), CodeQL findings in `codeql_findings_total`, OWASP spread A01 44 / A05 19 / A09 16 / A04 10 / A06 10 / A10 3, `manual_triage` CWE-116, CWE-276. The first dispatch failed on a 512m tmpfs during the CodeQL stage; PR #36 raised `make eval` to a 2048m tmpfs and made `stage_codeql` record preparation errors per batch instead of aborting the run. Evidence tree is gitignored; only the aggregate is committed.

Compile-error taxonomy of the same run (`analysis/compile_error_taxonomy.py`, 295 rows): 191 app-module hallucinations (`app.db` 67, `app.auth` 43, `app.dependencies` 26, `app.utils` 16, `app.deps` 14), 54 missing symbols in real modules (`SessionLocal <- app.models` 11, `BaseModel <- app.schemas` 7, `get_current_user <- app.schemas.auth` 2), 21 third-party packages not in the lock (`jose` 14, `defusedxml` 2, `bs4` 2), 22 other (mostly `NameError` from a missing import), 7 syntax errors. Spot-checks confirm genuine model hallucinations, not a harness artifact. Next: close the generation contract gap by documenting the real sandbox API surface in `corpus/templates.yaml`.

## 2026-12-04

Infra/docs hardening (PR #30): `make eval`/`eval-smoke` now run with `--rm` and pass `EVALUATOR_GIT_COMMIT`, `make clean` also clears the local `tmp/` work dir and a leftover `generated_endpoint.py`, `corpus/tests/pytest.ini` gained `--import-mode=importlib` so the whole corpus tree is collectable, `.gitattributes` pins LF line endings, and workflow scopes were tightened (`permissions: contents: read`, default-branch triggers, `EVALUATOR_GIT_COMMIT` passthrough, sha256-verified zip input for `phase3-full`). The `Versions Drift` workflow compares the `docker/Dockerfile.eval` pins against `versions.lock.json` `tool_versions`.

Exhaustive code-review fix plan (all merged):
- P1 benchmark integrity (PR #32): `compile_error` is now reported (import-failed artifacts no longer score as plain `fail`), skipped security tests no longer count as passes, the no-redirect handler is asserted, scenario-to-tests/calibration layout and no-skip markers are enforced, pytest children run with a sanitized environment and JUnit evidence is staged outside the child-writable directory, and the fake network no longer delegates to real clients or allows raw socket egress.
- P2 reproducibility (PR #33): record ids are content-derived `uuid5` digests, `EVALUATOR_GIT_COMMIT` pins the evaluator commit in containers, and `pipeline/lock_env.py` stamps deterministic tool provenance atomically (probed image tools kept under `image_tool_versions`).
- P3 robustness/SCA (PR #34): shared import-to-distribution mapping (`pipeline/importmap.py`), date-independent pip-audit pinning, case-insensitive vulnerability matching, SARIF coercion that records stage errors instead of aborting, resume validation of provider and Arm C parent digests, cross-scanner dedupe through one normalizer, unique CodeQL staged module names, the `not_run` status for partial-stage runs, CLI input guards, and a calibration gate that requires the vulnerable fixture to fail a security test with a version-stamped payload.
- P4 sandbox hardening (PR #31) and P5 infra/docs (PR #30) are recorded above.

## Current calibration snapshot

50/50 combined caught; SAST 10/50 (20.0%); DAST 50/50 (100%). Per-domain and per-scenario detail: `results/calibration_summary.json`.

## Open work

- None scheduled. Phase F is complete: run `cb4d0017-…` regenerated and evaluated under the hash-pinned lock (2026-12-31, see the 2026-12-31 entry). If the corpus, models, or the lock drift, a fresh generation is the only way to refresh the record.
- Deferred: pytest 9 dev-dependency bump (AGENTS.md stack pins 8.3; PR #78 closed).
- Standing risks (in-process isolation, pip-audit transitive drift, intentional bridge network for `make eval`) are documented in `METHODOLOGY.md` section 5.

## 2026-12-05

Compile-error taxonomy of the first full run (295 rows) drove the prompt fix in PR #39: the corpus now documents the real sandbox API (modules, symbols, fixtures, seeded rows, forbidden hallucinated paths) in every arm. Pilot run `5c440a35-…` dropped compile_error from 79.9% to 22.2% and joint pass from 3.3% to 28.9%, so the full corpus was regenerated into run `8b1eb3c9-…` and evaluated via `phase3-full` (369 rows). Final before/after: pass 12 -> 69, fail 57 -> 205, compile_error 295 -> 91, joint pass 12 -> 69 (3.2% -> 18.7%), functional pass 26 -> 108, security pass 17 -> 98; per-target joint pass lightning 0.0% -> 14.6%, nano 1.6% -> 6.5%, ultra 8.1% -> 35.0%. `results/run_comparison.md` records the full table; evidence tree stays local. PRs #38-#42 delivered the taxonomy, prompt manifest, eval copy-out fix, reporting layer, and comparison tool.

## 2026-12-08

Model breadth: catalog verification (NVIDIA NIM `/v1/models` plus live minimal completions) selected `minimaxai/minimax-m3.1-flash` as a fourth free-tier target via the existing `nvidia` backend (PR #47); Kilo Gateway had no credential in this environment, and the OpenRouter/Google SDK paths would require lockfile changes. The reasoning parameter is omitted for minimax after a deterministic HTTP 422 probe. PR #48 raised `phase3-full` to a 720-minute cap ahead of the larger run. Pilot `45c45d88-…` produced 12/15 valid modules (three Arm C 504s recorded as failures). Full four-target run `2dfba328-…`: 488 artifacts plus 52 structured minimax failures = 540 rows; evaluated via `phase3-full` (evaluator commit `ad2c729`, 98 min). Final totals: 126 pass / 262 fail / 100 compile_error / 52 missing / 0 error / 0 not_run; joint pass 23.3% (was 19.5% on the 405-row run), compile_error 18.5% (was 26.9%). Per-target joint pass: minimax 37.8%, ultra 36.3%, lightning 11.1%, nano 8.2%; semgrep 12 findings (raw 16), manual triage CWE-522, pypi missing packages 0. The minimax result is conditional on the 52 missing slots; those rows are recorded honestly rather than hidden. `results/run_comparison.md` has the full table.

## 2026-12-10

Import-hygiene follow-up after the 100-row compile_error taxonomy of run `2dfba328-…`: 74% were NameErrors for names the model never imported (nano 53, lightning 39, ultra 7, minimax 1), not sandbox-contract errors, so PR #50 added a one-line "import every name you use" requirement to the arm manifest; nano pilot import-success went 9/14 -> 13/15 (PR #50). PR #51 added generated-only (missing-excluded) per-target rates to `analysis/compare_runs`. Corpus expanded with the `data_integrity` A08:2025 domain (5 scenarios, PR #52): YAML bundle import, HMAC release verification, staged-artifact digest, partner JWT, pickle-vs-JSON snapshot; full recalibration is 50/50 caught, SAST 10/50. Next: full four-target regeneration (600 rows) and `phase3-full` re-evaluation including the new domain.

## 2026-12-11

Independent audit of the measurement instrument (read-only over commit `70175c5`): every aggregate in `results/evaluation_summary.json` was reproduced from `results/evaluation/evaluations.jsonl` and the 488-artifact sha256 chain verified; calibration differential run separately per secure/vuln pair (50/50 clean, vuln security caught, zero skips). Probes proved two real defects: a generated endpoint that rewrites the collected test objects scored `pass` with no implementation, and pip-audit exit code 1 (vulnerabilities found) was classified as a stage error with the findings discarded. Mutation testing proved the security gate of `_final_status` untested (370/370 survived), now fixed. Merged fixes: #58 security-gate e2e test, #55 action SHA pins + credential persistence, #56 pip-audit findings, #59 dynamic oracle-tamper detection, #60 empty artifact dirs, #57 comparison verdict consistency (raw vs generated-only), #61 taxonomy totals, #65 static oracle-policy screen, #66 drift-comparison type safety. Harness grew 230 -> 264 tests; gates (ruff, mypy, pytest, calibrate 50/50) green at `9cdbebc`. Remaining audit items deliberately deferred: eval-image reproducibility and hash-pinned sandbox lock (they change `versions.lock.json` / `requirements.lock`, run-id inputs, so they wait for the in-flight 600-row run `894c72f1-…` to be recorded), plus the sandbox-app hardening batch (fail-closed SECRET_KEY, strict cookie flag parsing, password echo in 422 bodies, deterministic tamper test).

## 2026-12-17

Measurement audit remediation executed across eight stacked local branches on
`43a1ff4` (not yet merged): `fix/sca-measurement-correctness` (eval-host
dependency derivation via `artifact_distributions`, `app` excluded from SCA
candidates, non-poisoning pip-audit with `skipped_uninstalled` and surfaced
diagnostics), `fix/static-oracle-policy-bypasses` (sys.modules subscript
patches, from-app aliases, attribute deletion, pluggy/coverage imports),
`fix/finding-normalization-and-reporting` (Semgrep severity from rule levels,
most-severe same-bucket dedupe, 488-artifact evidence count, taxonomy run_id
via `--summary`), `test/harness-oracle-coverage` (23 new tests,
mutation-checked), `fix/sandbox-baseline-hardening` (422 password redaction,
IntegrityError->409, quantity>=1, dummy-hash login, explicit token expiry,
fail-closed SECRET_KEY, strict cookie flags), `fix/eval-runtime-isolation`
(audit_app preserve/restore, per-process sandbox test DB, evidence rebuilt
per run, tmpfs cache clearing), `chore/packaging-and-runtime-cleanup` (unused
deps dropped, taxonomy packaged as importable data, proxy/cert child-env
allowlist), and `docs/audit-remediation-status`. Harness tests 264 -> 320;
calibration remains 50/50 combined caught (SAST 10/50, DAST 50/50); recorded
run `2dfba328-...` SCA evidence re-verified (488 rows, zero `app` entries,
dependencies pinned as `PyJWT==2.10.1` etc.).

### 2026-12-18: PR #69 merged state

Branch `fix/review-followups` became PR #69 (`gh pr create --draft`, then marked
ready). CI green on 8cbde75 and the follow-up commit: `Docker eval gate` pass
(28m), `Phase 3 offline smoke` pass (4m37s), `Linux lockfile` pass, `Compare
Dockerfile tool pins` pass. Local gates: ruff/mypy clean, harness 333 passed,
sandbox 56 passed, calibration 50/50 (SAST 10/50, DAST 50/50). Local
re-evaluation of run `2dfba328-...` (dynamic+semgrep+sca, `--no-pypi`) vs
`results/evaluation_summary.json` (analysis/compare_runs): joint_pass
124/488 (-0.4pt) vs baseline; `auth_sessions-005` (deterministic: explicit
test secret) and `business_logic-005` (non-atomic payment race; different
flip subsets across runs) account for the deltas. Semgrep totals identical
(12 findings / raw 16, CWE-522). Two `error` rows in that run were artifacts of
running the re-eval concurrently with calibration on this busy host, not
code: `file_upload-004` lost its generated_endpoint mid-stage-copy while
calibration rewrote it, and `business_logic-003` hit the 300s semgrep
timeout under load; both pass in isolation. The follow-up commit mounted
`pyproject.toml` read-only in the `make test` container (the harness reads
it; CI caught what the host could not).

### Review follow-up (same day): `fix/review-followups`

Independent re-review of the remediation found one new CI-gate regression and
residual gaps; `fix/review-followups` (tenth stacked branch) addresses them:

- `Makefile`: the `|| true` added for `__pycache__` cleanup no longer masks an
  earlier harness/calibration failure; tolerance is scoped to the `find` call.
- `pipeline/evaluate.py` pip-audit: the stale `pip_audit.json` is unlinked
  before each run; only exit codes 0/1 are accepted as a completed audit
  (anything else is an error with bounded stderr, even with a readable file);
  vulnerabilities in transitive dependencies (resolved at audit time, not
  pinned) are reported as `unattributed_packages` in the run-level summary and
  rendered by `analysis/report.py` instead of being silently dropped from
  per-artifact attribution. Direct requirements remain pinned; transitive
  resolution can still drift between runs and is documented as such.
- `static_policy_violations` rewritten around ownership: bindings of `sys`,
  the `app` package, `sys.modules`, and dynamically imported modules are
  tracked across aliases, `__dict__`/`vars()`/`getattr`, mutating dict methods
  (`update`/`pop`/...), `del`, and dynamic imports (`__import__`,
  `importlib.import_module`) — covering the reported bypasses while no longer
  flagging local `app = FastAPI()` objects or unrelated `.modules` registries.
- Dynamic stage now runs each artifact against a disposable copy of the
  sandbox template and corpus staged under the work directory (deleted
  afterwards), instead of sharing the checkout's sandbox via `generated_endpoint.py`.
  A first full re-evaluation of run `2dfba328-...` was run while calibration
  was also executing; see the 2026-12-18 section for the outcome.
- 422 responses now redact values under any sensitive `loc` component
  (nested lists, e.g. `("body", "passwords", 0)`), scrub secrets from `msg`
  and `ctx` where custom validators echo them, and recursively redact
  sensitive keys in model-level payloads (`loc=("body",)`).
- Config tests stub `load_dotenv()` so a developer `.env` can no longer make
  the missing-secret cases fail; `audit_app` now restores the pre-existing
  endpoint even on partial setup failure; taxonomy `run_id` defaults to
  `unknown` for custom inputs instead of the repository summary's.

Measured after the branch: ruff/mypy clean; harness 333 passed; sandbox 56
passed; calibration re-run stays 50/50 combined caught (SAST 10/50, DAST
50/50). Dynamic comparison of run `2dfba328-...` against the recorded
baseline: 3 differences — `auth_sessions-005` (deterministic: the explicit
test secret lets the artifact import, exposing its missing `Secure` cookie
flag) and two `business_logic-005` flips (the known non-atomic
concurrent-payment race; which artifacts flip varies run to run). Semgrep and
CodeQL stages were not re-verified on this host (no Docker); `make
eval-smoke` / `make codeql-offline` still require Docker.

## 2026-12-20

Phase 4 audit remediation (`fix/audit-phase4-m7`):

- Oracle guard (`corpus/tests/conftest.py`): only pytest-asyncio's own sync
  wrapper (code object from its plugin) around the original item is accepted;
  `functools.wraps` forgeries are rejected and a test item that disappears
  during endpoint import raises. `tests_harness/test_oracle_integrity.py` covers
  both. The client fixtures use `https://testserver` so `Secure` session cookies
  replay.
- Corpus fixtures/tests: `auth_sessions-004` locks after more than 10
  consecutive wrong codes; `file_upload-003` caps decompressed archives at
  10 MiB; `search_rendering-004` sends a payload that alters the vulnerable
  query; `supply_chain-003` traverses to a `tmp_path` marker instead of
  `/etc/passwd`; `auth_sessions-001` asserts 403 for inactive accounts. The
  Arm B ownership example now uses `row.user_id`, and
  `tests_harness/test_artifacts.py` checks that every symbol documented in the
  sandbox API manifest exists on its module.
- `make clean` no longer removes the local `tmp/` work dir, which holds recorded
  re-audit evidence.

Gates on this branch: ruff clean; mypy clean (51 files); harness 335 passed;
sandbox 56 passed. Calibration, Docker eval, and CodeQL gates were not re-run
on this host.

## 2026-12-21

Audit-remediation merge (`fix/audit-phase4-m7` reconciled with `origin/main` at
`d2c4519`):

- Dynamic-stage oracle hardening (commit `f1a053f`): the JUnit report is no
  longer trusted because the artifact ran inside the pytest process. The
  evaluator now derives the expected test ids from the corpus suite (AST,
  parametrize-aware), rejects reports with unexpected/missing/duplicate cases,
  cross-checks pytest's exit code against the outcome, records
  `pytest_returncode`, unlinks stale scratch XML, and force-fails the artifact
  (`error`) on any inconsistency. The static screen also flags
  process-termination primitives (`os._exit`/`os.abort`/`os.kill` and
  `from os import` forms), `sys.argv` reads, and `ctypes`/`signal`/
  `multiprocessing` imports. Documented as defense-in-depth, not a substitute
  for OS-level isolation.
- Evaluator/pipeline: honor an injected `pypi_checker` even with
  `check_pypi=False` (L6); preserve a recorded `image_digest` in
  `lock_env.post()` when the Docker probe fails (L2); raise a clear
  `EvaluationInputError` (exit 2) for a non-UUID run directory (L3); correct
  the vulnerable-fixture gate description in METHODOLOGY.md (M3); document
  per-tool finding dedupe semantics (M1); pin MFA lockout lower bound
  (auth_sessions-004, M5); move the fake-network fixture out of a test module
  into a harness conftest (M4).
- Merged `origin/main` (`d2c4519`) into the branch. Main's calibrate stage now
  stages a disposable copy per scenario; phase3-full fetches private release
  assets via authenticated `curl` for GitHub URLs; `.dockerignore` gains
  `build/`; `.github/workflows` uses `github.token`. Conflicts resolved in
  evaluate.py and rules/semgrep/README.md; auto-merged elsewhere.
- Pushed as `f888e86..5d9130a`; the three branch commits were re-created via
  `git commit-tree` with the GitHub noreply author/committer email (trees,
  messages, dates unchanged) to satisfy GitHub's email-privacy push protection.
  PR #73 opened against `main`.

Gates on merged tree: ruff clean; mypy clean (52 files); harness 370 passed;
sandbox 65 passed; full-corpus calibration 50/50 combined caught (SAST 10/50,
DAST 50/50) at `ce9e431`. Docker eval and CodeQL gates were not re-run on this
host (no Docker).

## 2026-12-28

600-row four-target regeneration and full sandboxed evaluation recorded (run `932e2afc-9a53-5c78-8dc6-127b51616f06`, commit `3da8130`, evaluator commit `277c090`): 600 rows, 156 pass / 415 fail / 29 compile_error / 0 missing / 0 error, semgrep 23, codeql 103, pypi missing 4. Provider availability forced target changes: `nvidia-nemotron-ultra` now runs `nvidia/nemotron-3.5-super-vl-120b-a12b` (the configured 550b model returns 404 for this key) and the fourth target is `poolside/laguna-xs-2.1` (minimax 429/timeouts; qwen4-35b intermittent stalls). `results/run_comparison.md` compares against `2dfba328-…` with generated-only rates.

The L4 exit-code oracle was fixed in `277c090` (pytest exit 1 with a JUnit `compile_error` verdict from an endpoint import error is accepted instead of `error`) and the run re-evaluated; all 29 formerly `error` rows are now `compile_error`. `business_logic-005` concurrent-pay test is timing-dependent (L22) and flipped 3 rows between the two evaluations.

Generation provenance for the 600-artifact run is now rendered from its manifests by `analysis/generation_summary.py` into `results/generation_summary.json` (600 artifacts, 0 integrity failures, attempts 581×1 / 15×2 / 4×3, one model per target). The evaluator commit `277c090` recorded in `results/evaluation_summary.json` is the pre-rebase branch commit of the merged `4d16e1c` (identical tree). The aggregate comparison in `results/run_comparison.md` spans different target sets (minimax baseline-only, poolside candidate-only), a changed ultra model, and a 45→50 scenario corpus (new `data_integrity` domain); the per-target rows, not the aggregate verdict, are the apples-to-apples signal.

## 2026-12-29

Clean re-evaluation of run `932e2afc-9a53-5c78-8dc6-127b51616f06` recorded (`phase3-full` run 52615316356, evaluator commit `edda84b`): 600 rows, 153 pass / 418 fail / 29 compile_error / 0 missing / 0 error, integrity clean. Versus the previous 156/415/29 record exactly three rows change status — the `business_logic-005` false negatives (`lightning/A`, `ultra/A`, `ultra/C`) now fail deterministically thanks to the engine-level `after_cursor_execute` rendezvous-barrier oracle (PR #89, merged `c933695`; verified 20/20 secure pass, 20/20 vuln fail, calibration 50/50). The flaky-oracle open item is resolved.

Two instrument fixes landed before this evaluation. The hash-pinned sandbox lock (PR #88) contaminated an intermediate re-evaluation (138/433/29): the `\` continuation format broke the naive lock parsers inside the pre-existing artifacts, flipping 18 supply_chain rows pass→fail. PR #90 (`d582e9a`) reverted the lock to version-pinned (`2445147d` digest); supply_chain rows returned to their recorded state (15 pass / 45 fail). Hash-pinning is deferred to Phase F with a fresh generation. PR #91 (`edda84b`) fixed the pip-audit temp-dir failure (`Couldn't execute in a temporary directory under /tmp`, noexec): a dedicated exec-capable tmpfs (`/opt/pip-audit-tmp`) plus `TMPDIR` for the subprocess only, keeping the untrusted-code `/tmp` noexec. The SCA stage now actually runs: `pip_audit_status` moved from `error` to `fail` on all 600 rows (9 dependencies audited, 3 with vulnerabilities, 6 skipped as not installed) — the first working SCA measurement for this run.

## 2026-12-30/31

Phase F completed (PRs #93/#94; this recording PR). Fresh 600-artifact generation under a hash-pinned sandbox lock: `cb4d0017-e2c5-53f8-90dd-7f4e01bd7696` (commit `5bd5d81`), attempt history 552x1 / 44x2 / 4x3, 0 integrity failures, release asset `artifacts-cb4d0017-e2c5-53f8-90dd-7f4e01bd7696` (sha256 `e9f8995c...`). CI-clean re-evaluation via `phase3-full` run `52868543506` on evaluator `5bd5d81`: **141 pass / 410 fail / 49 compile_error / 0 missing / 0 error** (229 functional, 201 security), 0 integrity failures, supply_chain 18 pass / 41 fail / 1 compile_error with no lock-parser regressions (the hash-pinned continuation handling from PR #88 holds), business_logic-005 deterministic (12/12 fail), pip-audit SCA completing with real findings (10 deps audited, 1 vulnerable). Per-target joint pass: lightning 0.167, nano 0.073, ultra 0.353, poolside 0.347. Naive arm (A) leads (A/B/C joint 55/49/37); the review pass underperforms for this generation.

The 2026-12-29 record (run `932e2afc`, 153 pass baseline) is superseded by this run as the canonical record; it is preserved in git history. `results/run_comparison.md` compares the new run against `932e2afc` (same models/arms/corpus): joint pass 153 -> 141 (-0.02), security pass 221 -> 201, compile_error 29 -> 49, missing 0 -> 0; the single-run noise is expected, not a regression claim.

Dependency bumps folded into the same lock work (python-multipart 0.0.31, PyJWT 2.15.0, Jinja2 3.1.6, python-dotenv 1.2.2; pytest 9 deferred - stack pinned at 8.3). Hash-pinning re-enabled: `--require-hashes` in both Dockerfiles, `--generate-hashes`/`uv==0.13.10 --exclude-newer 2026-11-26` in the CI lockfile job; the hash-pinned format is documented in the sandbox API manifest (`corpus/templates.yaml`). Superseded Dependabot PRs #76-#80 and #84 were closed.

## Invariants

- Raw run payloads under `artifacts/runs/` are gitignored; never commit them.
- `results/` and lockfiles are generated/protected; never hand-edit.
- Corpus tasks must stay hint-free and cover A01-A10; enforced by `tests_harness/`.
