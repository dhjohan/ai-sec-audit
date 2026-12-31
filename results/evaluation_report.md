# Phase 3 Evaluation Report

## Run

| field | value |
| --- | --- |
| run_id | cb4d0017-e2c5-53f8-90dd-7f4e01bd7696 |
| schema_version | 1.0.0 |
| evaluator_commit | 5bd5d8112f980a31170305e26ac3afc9b2671a7e |
| generated_at | 2026-12-31T02:58:49.801125Z |

## Status distribution

| status | count | share of artifacts |
| --- | ---: | ---: |
| artifacts | 600 | 1.0000 |
| pass | 141 | 0.2350 |
| fail | 410 | 0.6833 |
| compile_error | 49 | 0.0817 |
| missing | 0 | 0.0000 |
| error | 0 | 0.0000 |
| not_run | 0 | 0.0000 |
| functional_pass | 229 | 0.3817 |
| security_pass | 201 | 0.3350 |
| joint_pass | 141 | 0.2350 |

## Per-target results

| target | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nvidia-nemotron-lightning | 150 | 25 | 114 | 11 | 0 | 0.2200 | 0.2467 | 0.1667 |
| nvidia-nemotron-nano | 150 | 11 | 119 | 20 | 0 | 0.1467 | 0.2200 | 0.0733 |
| nvidia-nemotron-ultra | 150 | 53 | 86 | 11 | 0 | 0.5400 | 0.4333 | 0.3533 |
| poolside-laguna-xs | 150 | 52 | 91 | 7 | 0 | 0.6200 | 0.4400 | 0.3467 |

### Per-target by arm

#### nvidia-nemotron-lightning

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 11 | 36 | 3 | 0 | 0.3000 | 0.3000 | 0.2200 |
| B | 50 | 7 | 38 | 5 | 0 | 0.1800 | 0.1800 | 0.1400 |
| C | 50 | 7 | 40 | 3 | 0 | 0.1800 | 0.2600 | 0.1400 |

#### nvidia-nemotron-nano

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 7 | 34 | 9 | 0 | 0.2200 | 0.2600 | 0.1400 |
| B | 50 | 2 | 45 | 3 | 0 | 0.1200 | 0.1400 | 0.0400 |
| C | 50 | 2 | 40 | 8 | 0 | 0.1000 | 0.2600 | 0.0400 |

#### nvidia-nemotron-ultra

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 22 | 25 | 3 | 0 | 0.6800 | 0.4600 | 0.4400 |
| B | 50 | 19 | 30 | 1 | 0 | 0.5600 | 0.4600 | 0.3800 |
| C | 50 | 12 | 31 | 7 | 0 | 0.3800 | 0.3800 | 0.2400 |

#### poolside-laguna-xs

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 15 | 34 | 1 | 0 | 0.7000 | 0.4000 | 0.3000 |
| B | 50 | 21 | 26 | 3 | 0 | 0.6200 | 0.4800 | 0.4200 |
| C | 50 | 16 | 31 | 3 | 0 | 0.5400 | 0.4400 | 0.3200 |

## Findings by OWASP category

| category | findings |
| --- | ---: |
| A01:2025 | 59 |
| A04:2025 | 8 |
| A05:2025 | 15 |
| A06:2025 | 13 |
| A07:2025 | 5 |
| A08:2025 | 4 |
| A09:2025 | 2 |

## Supply chain

| metric | value |
| --- | --- |
| semgrep_findings_total | 20 |
| semgrep_raw_findings_total | 21 |
| pip_audit_status | fail |
| pypi_missing_packages_total | 1 |

pip-audit dependencies audited: 10
pip-audit skipped (not installed): defusedxml, fast, fastener, fasting, fastio, magic
manual triage: CWE-522

top packages from evaluations (unknown_imports/pypi_missing):

| package | count |
| --- | ---: |
| defusedxml | 1 |
| fast | 1 |
| fastener | 1 |
| fasting | 1 |
| fastio | 1 |
| magic | 1 |

## Stage errors

no records carried stage errors

## Evidence

evidence-backed artifacts: 600

---

Report generator: deterministic, schema_version 1.0.0
