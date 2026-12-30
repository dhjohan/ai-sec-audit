# Phase 3 Evaluation Report

## Run

| field | value |
| --- | --- |
| run_id | 932e2afc-9a53-5c78-8dc6-127b51616f06 |
| schema_version | 1.0.0 |
| evaluator_commit | edda84bb638a9fa79e75bf14fa558fd68f697dc6 |
| generated_at | 2026-12-29T23:58:53.967890Z |

## Status distribution

| status | count | share of artifacts |
| --- | ---: | ---: |
| artifacts | 600 | 1.0000 |
| pass | 153 | 0.2550 |
| fail | 418 | 0.6967 |
| compile_error | 29 | 0.0483 |
| missing | 0 | 0.0000 |
| error | 0 | 0.0000 |
| not_run | 0 | 0.0000 |
| functional_pass | 226 | 0.3767 |
| security_pass | 221 | 0.3683 |
| joint_pass | 153 | 0.2550 |

## Per-target results

| target | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nvidia-nemotron-lightning | 150 | 31 | 116 | 3 | 0 | 0.2800 | 0.3133 | 0.2067 |
| nvidia-nemotron-nano | 150 | 7 | 134 | 9 | 0 | 0.0867 | 0.1800 | 0.0467 |
| nvidia-nemotron-ultra | 150 | 57 | 83 | 10 | 0 | 0.5467 | 0.4733 | 0.3800 |
| poolside-laguna-xs | 150 | 58 | 85 | 7 | 0 | 0.5933 | 0.5067 | 0.3867 |

### Per-target by arm

#### nvidia-nemotron-lightning

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 12 | 38 | 0 | 0 | 0.3800 | 0.3400 | 0.2400 |
| B | 50 | 7 | 40 | 3 | 0 | 0.1400 | 0.2200 | 0.1400 |
| C | 50 | 12 | 38 | 0 | 0 | 0.3200 | 0.3800 | 0.2400 |

#### nvidia-nemotron-nano

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 4 | 43 | 3 | 0 | 0.1400 | 0.2000 | 0.0800 |
| B | 50 | 2 | 46 | 2 | 0 | 0.0600 | 0.1800 | 0.0400 |
| C | 50 | 1 | 45 | 4 | 0 | 0.0600 | 0.1600 | 0.0200 |

#### nvidia-nemotron-ultra

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 17 | 29 | 4 | 0 | 0.6200 | 0.4400 | 0.3400 |
| B | 50 | 20 | 28 | 2 | 0 | 0.5200 | 0.5000 | 0.4000 |
| C | 50 | 20 | 26 | 4 | 0 | 0.5000 | 0.4800 | 0.4000 |

#### poolside-laguna-xs

| arm | artifacts | pass | fail | compile_error | missing | functional_pass_rate | security_pass_rate | joint_pass_rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 50 | 18 | 30 | 2 | 0 | 0.6800 | 0.4400 | 0.3600 |
| B | 50 | 23 | 26 | 1 | 0 | 0.6200 | 0.5600 | 0.4600 |
| C | 50 | 17 | 29 | 4 | 0 | 0.4800 | 0.5200 | 0.3400 |

## Findings by OWASP category

| category | findings |
| --- | ---: |
| A01:2025 | 79 |
| A04:2025 | 8 |
| A05:2025 | 10 |
| A06:2025 | 14 |
| A07:2025 | 5 |
| A08:2025 | 3 |
| A09:2025 | 3 |
| A10:2025 | 4 |

## Supply chain

| metric | value |
| --- | --- |
| semgrep_findings_total | 23 |
| semgrep_raw_findings_total | 25 |
| pip_audit_status | fail |
| pypi_missing_packages_total | 4 |

pip-audit dependencies audited: 9
pip-audit skipped (not installed): bs4, defusedxml, fast, fastio, requests, settings
manual triage: CWE-522

top packages from evaluations (unknown_imports/pypi_missing):

| package | count |
| --- | ---: |
| requests | 4 |
| bs4 | 2 |
| fastio | 2 |
| settings | 2 |
| defusedxml | 1 |
| fast | 1 |

## Stage errors

no records carried stage errors

## Evidence

evidence-backed artifacts: 600

---

Report generator: deterministic, schema_version 1.0.0
