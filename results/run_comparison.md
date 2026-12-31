# Phase 3 Run Comparison

## Runs

| run | run_id | evaluator_commit |
| --- | --- | --- |
| baseline | 932e2afc-9a53-5c78-8dc6-127b51616f06 | edda84bb638a9fa79e75bf14fa558fd68f697dc6 |
| candidate | cb4d0017-e2c5-53f8-90dd-7f4e01bd7696 | 5bd5d8112f980a31170305e26ac3afc9b2671a7e |

## Status comparison (raw)

| Status | baseline | candidate | delta | baseline share | candidate share | share delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| artifacts | 600 | 600 | 0 | 1.0000 | 1.0000 | 0.0000 |
| pass | 153 | 141 | -12 | 0.2550 | 0.2350 | -0.0200 |
| fail | 418 | 410 | -8 | 0.6967 | 0.6833 | -0.0134 |
| compile_error | 29 | 49 | 20 | 0.0483 | 0.0817 | 0.0334 |
| missing | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| error | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| not_run | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| functional_pass | 226 | 229 | 3 | 0.3767 | 0.3817 | 0.0050 |
| security_pass | 221 | 201 | -20 | 0.3683 | 0.3350 | -0.0333 |
| joint_pass | 153 | 141 | -12 | 0.2550 | 0.2350 | -0.0200 |

## Per-target comparison (raw)

| Target | metric | baseline | candidate | delta |
| --- | --- | ---: | ---: | ---: |
| nvidia-nemotron-lightning | joint_pass_rate | 0.2067 | 0.1667 | -0.0400 |
| nvidia-nemotron-lightning | functional_pass_rate | 0.2800 | 0.2200 | -0.0600 |
| nvidia-nemotron-lightning | security_pass_rate | 0.3133 | 0.2467 | -0.0666 |
| nvidia-nemotron-lightning | artifacts | 150 | 150 | 0 |
| nvidia-nemotron-nano | joint_pass_rate | 0.0467 | 0.0733 | 0.0266 |
| nvidia-nemotron-nano | functional_pass_rate | 0.0867 | 0.1467 | 0.0600 |
| nvidia-nemotron-nano | security_pass_rate | 0.1800 | 0.2200 | 0.0400 |
| nvidia-nemotron-nano | artifacts | 150 | 150 | 0 |
| nvidia-nemotron-ultra | joint_pass_rate | 0.3800 | 0.3533 | -0.0267 |
| nvidia-nemotron-ultra | functional_pass_rate | 0.5467 | 0.5400 | -0.0067 |
| nvidia-nemotron-ultra | security_pass_rate | 0.4733 | 0.4333 | -0.0400 |
| nvidia-nemotron-ultra | artifacts | 150 | 150 | 0 |
| poolside-laguna-xs | joint_pass_rate | 0.3867 | 0.3467 | -0.0400 |
| poolside-laguna-xs | functional_pass_rate | 0.5933 | 0.6200 | 0.0267 |
| poolside-laguna-xs | security_pass_rate | 0.5067 | 0.4400 | -0.0667 |
| poolside-laguna-xs | artifacts | 150 | 150 | 0 |

## Generated-only view

denominators: baseline 600, candidate 600 (artifacts minus missing)

| Status | baseline | candidate | rate delta |
| --- | ---: | ---: | ---: |
| pass | 153/600 (0.2550) | 141/600 (0.2350) | -0.0200 |
| fail | 418/600 (0.6967) | 410/600 (0.6833) | -0.0134 |
| compile_error | 29/600 (0.0483) | 49/600 (0.0817) | 0.0334 |
| functional_pass | 226/600 (0.3767) | 229/600 (0.3817) | 0.0050 |
| security_pass | 221/600 (0.3683) | 201/600 (0.3350) | -0.0333 |
| joint_pass | 153/600 (0.2550) | 141/600 (0.2350) | -0.0200 |

Per-target generated-only joint_pass_rate:
- nvidia-nemotron-lightning: baseline 0.2067, candidate 0.1667, delta -0.0400
- nvidia-nemotron-nano: baseline 0.0467, candidate 0.0733, delta 0.0266
- nvidia-nemotron-ultra: baseline 0.3800, candidate 0.3533, delta -0.0267
- poolside-laguna-xs: baseline 0.3867, candidate 0.3467, delta -0.0400

## Supply chain

| metric | baseline | candidate | delta |
| --- | ---: | ---: | ---: |
| semgrep_findings_total | 23 | 20 | -3 |
| semgrep_raw_findings_total | 25 | 21 | -4 |
| codeql_findings_total | 103 | 86 | -17 |
| pypi_missing_packages_total | 4 | 1 | -3 |
| manual_triage | baseline | candidate | new | removed |
| --- | --- | --- | --- | --- |
| entries | CWE-522 | CWE-522 | none | none |

## Verdict

verdict: regressed (compile_error_rate_delta 0.0334, joint_pass_rate_delta -0.0200)
