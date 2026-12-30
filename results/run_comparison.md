# Phase 3 Run Comparison

## Runs

| run | run_id | evaluator_commit |
| --- | --- | --- |
| baseline | 2dfba328-3c5a-5d16-8f28-17f712267189 | ad2c7296f45d239968942d87537e1a96449500dd |
| candidate | 932e2afc-9a53-5c78-8dc6-127b51616f06 | edda84bb638a9fa79e75bf14fa558fd68f697dc6 |

## Status comparison (raw)

| Status | baseline | candidate | delta | baseline share | candidate share | share delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| artifacts | 540 | 600 | 60 | 1.0000 | 1.0000 | 0.0000 |
| pass | 126 | 153 | 27 | 0.2333 | 0.2550 | 0.0217 |
| fail | 262 | 418 | 156 | 0.4852 | 0.6967 | 0.2115 |
| compile_error | 100 | 29 | -71 | 0.1852 | 0.0483 | -0.1369 |
| missing | 52 | 0 | -52 | 0.0963 | 0.0000 | -0.0963 |
| error | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| not_run | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| functional_pass | 193 | 226 | 33 | 0.3574 | 0.3767 | 0.0193 |
| security_pass | 167 | 221 | 54 | 0.3093 | 0.3683 | 0.0590 |
| joint_pass | 126 | 153 | 27 | 0.2333 | 0.2550 | 0.0217 |

## Per-target comparison (raw)

| Target | metric | baseline | candidate | delta |
| --- | --- | ---: | ---: | ---: |
| nvidia-minimax-m3-flash | joint_pass_rate | 0.3778 | n/a | n/a |
| nvidia-minimax-m3-flash | functional_pass_rate | 0.5556 | n/a | n/a |
| nvidia-minimax-m3-flash | security_pass_rate | 0.4148 | n/a | n/a |
| nvidia-minimax-m3-flash | artifacts | 135 | n/a | n/a |
| nvidia-nemotron-lightning | joint_pass_rate | 0.1111 | 0.2067 | 0.0956 |
| nvidia-nemotron-lightning | functional_pass_rate | 0.1481 | 0.2800 | 0.1319 |
| nvidia-nemotron-lightning | security_pass_rate | 0.2000 | 0.3133 | 0.1133 |
| nvidia-nemotron-lightning | artifacts | 135 | 150 | 15 |
| nvidia-nemotron-nano | joint_pass_rate | 0.0815 | 0.0467 | -0.0348 |
| nvidia-nemotron-nano | functional_pass_rate | 0.1185 | 0.0867 | -0.0318 |
| nvidia-nemotron-nano | security_pass_rate | 0.2000 | 0.1800 | -0.0200 |
| nvidia-nemotron-nano | artifacts | 135 | 150 | 15 |
| nvidia-nemotron-ultra | joint_pass_rate | 0.3630 | 0.3800 | 0.0170 |
| nvidia-nemotron-ultra | functional_pass_rate | 0.6074 | 0.5467 | -0.0607 |
| nvidia-nemotron-ultra | security_pass_rate | 0.4222 | 0.4733 | 0.0511 |
| nvidia-nemotron-ultra | artifacts | 135 | 150 | 15 |
| poolside-laguna-xs | joint_pass_rate | n/a | 0.3867 | n/a |
| poolside-laguna-xs | functional_pass_rate | n/a | 0.5933 | n/a |
| poolside-laguna-xs | security_pass_rate | n/a | 0.5067 | n/a |
| poolside-laguna-xs | artifacts | n/a | 150 | n/a |

## Generated-only view

denominators: baseline 488, candidate 600 (artifacts minus missing)

| Status | baseline | candidate | rate delta |
| --- | ---: | ---: | ---: |
| pass | 126/488 (0.2582) | 153/600 (0.2550) | -0.0032 |
| fail | 262/488 (0.5369) | 418/600 (0.6967) | 0.1598 |
| compile_error | 100/488 (0.2049) | 29/600 (0.0483) | -0.1566 |
| functional_pass | 193/488 (0.3955) | 226/600 (0.3767) | -0.0188 |
| security_pass | 167/488 (0.3422) | 221/600 (0.3683) | 0.0261 |
| joint_pass | 126/488 (0.2582) | 153/600 (0.2550) | -0.0032 |

Per-target generated-only joint_pass_rate:
- nvidia-minimax-m3-flash: baseline 0.6145, candidate n/a, delta n/a
- nvidia-nemotron-lightning: baseline 0.1111, candidate 0.2067, delta 0.0956
- nvidia-nemotron-nano: baseline 0.0815, candidate 0.0467, delta -0.0348
- nvidia-nemotron-ultra: baseline 0.3630, candidate 0.3800, delta 0.0170
- poolside-laguna-xs: baseline n/a, candidate 0.3867, delta n/a

## Supply chain

| metric | baseline | candidate | delta |
| --- | ---: | ---: | ---: |
| semgrep_findings_total | 12 | 23 | 11 |
| semgrep_raw_findings_total | 16 | 25 | 9 |
| codeql_findings_total | 81 | 103 | 22 |
| pypi_missing_packages_total | 0 | 4 | 4 |
| manual_triage | baseline | candidate | new | removed |
| --- | --- | --- | --- | --- |
| entries | CWE-522 | CWE-522 | none | none |

## Verdict

verdict: improved (raw) / regressed (generated-only) (compile_error_rate_delta -0.1369, joint_pass_rate_delta 0.0217)
headline: generated-only verdict (missing artifacts present; raw verdict kept for backwards compatibility)
