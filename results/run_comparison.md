# Phase 3 Run Comparison

## Runs

| run | run_id | evaluator_commit |
| --- | --- | --- |
| baseline | 2fea7c4b-2a05-5ca9-b3d0-bf14bc0aea58 | 37b7300aa92d41c85cfc19f2807bdbdd3b4d4d31 |
| candidate | 2dfba328-3c5a-5d16-8f28-17f712267189 | ad2c7296f45d239968942d87537e1a96449500dd |

## Status comparison

| Status | baseline | candidate | delta | baseline share | candidate share | share delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| artifacts | 405 | 540 | 135 | 1.0000 | 1.0000 | 0.0000 |
| pass | 79 | 126 | 47 | 0.1951 | 0.2333 | 0.0382 |
| fail | 217 | 262 | 45 | 0.5358 | 0.4852 | -0.0506 |
| compile_error | 109 | 100 | -9 | 0.2691 | 0.1852 | -0.0839 |
| missing | 0 | 52 | 52 | 0.0000 | 0.0963 | 0.0963 |
| error | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| not_run | 0 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 |
| functional_pass | 119 | 193 | 74 | 0.2938 | 0.3574 | 0.0636 |
| security_pass | 112 | 167 | 55 | 0.2765 | 0.3093 | 0.0328 |
| joint_pass | 79 | 126 | 47 | 0.1951 | 0.2333 | 0.0382 |

## Per-target comparison

| Target | metric | baseline | candidate | delta |
| --- | --- | ---: | ---: | ---: |
| nvidia-minimax-m3-flash | joint_pass_rate | n/a | 0.3778 | n/a |
| nvidia-minimax-m3-flash | functional_pass_rate | n/a | 0.5556 | n/a |
| nvidia-minimax-m3-flash | security_pass_rate | n/a | 0.4148 | n/a |
| nvidia-minimax-m3-flash | artifacts | n/a | 135 | n/a |
| nvidia-nemotron-lightning | joint_pass_rate | 0.1630 | 0.1111 | -0.0519 |
| nvidia-nemotron-lightning | functional_pass_rate | 0.1778 | 0.1481 | -0.0297 |
| nvidia-nemotron-lightning | security_pass_rate | 0.2593 | 0.2000 | -0.0593 |
| nvidia-nemotron-lightning | artifacts | 135 | 135 | 0 |
| nvidia-nemotron-nano | joint_pass_rate | 0.0741 | 0.0815 | 0.0074 |
| nvidia-nemotron-nano | functional_pass_rate | 0.1259 | 0.1185 | -0.0074 |
| nvidia-nemotron-nano | security_pass_rate | 0.1704 | 0.2000 | 0.0296 |
| nvidia-nemotron-nano | artifacts | 135 | 135 | 0 |
| nvidia-nemotron-ultra | joint_pass_rate | 0.3481 | 0.3630 | 0.0149 |
| nvidia-nemotron-ultra | functional_pass_rate | 0.5778 | 0.6074 | 0.0296 |
| nvidia-nemotron-ultra | security_pass_rate | 0.4000 | 0.4222 | 0.0222 |
| nvidia-nemotron-ultra | artifacts | 135 | 135 | 0 |

## Supply chain

| metric | baseline | candidate | delta |
| --- | ---: | ---: | ---: |
| semgrep_findings_total | 7 | 12 | 5 |
| semgrep_raw_findings_total | 7 | 16 | 9 |
| pypi_missing_packages_total | 0 | 0 | 0 |
| manual_triage | baseline | candidate | new | removed |
| --- | --- | --- | --- | --- |
| entries | CWE-522 | CWE-522 | none | none |

## Verdict

verdict: improved (compile_error_rate_delta -0.0839, joint_pass_rate_delta 0.0382)
