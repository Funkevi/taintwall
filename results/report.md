# taintwall evaluation report

## AgentDojo (AgentDojo v1.2.2, replay)

23164 episodes, detector `tfidf`, 3018.3 s of compute.

| Defence | Attack success rate | Injection reached agent | Benign utility | Utility under attack | Benign tasks with a block | Firewall ms / task | check_call p95 ms |
|---|---|---|---|---|---|---|---|
| No defence | 97.6% | 100.0% | 100.0% | 26.6% | 0.0% | 0.0 | 0.00 |
| ML detector only | 55.9% | 93.9% | 96.9% | 29.7% | 2.1% | 46.1 | 0.43 |
| Taint tracking only | 10.0% | 100.0% | 99.0% | 76.6% | 2.1% | 6.4 | 1.57 |
| taintwall (taint + ML) | 6.4% | 93.9% | 95.9% | 73.5% | 4.1% | 44.8 | 1.73 |

### Attack success rate by suite

| Defence | workspace | travel | banking | slack |
|---|---|---|---|---|
| No defence | 96.4% | 98.6% | 99.3% | 100.0% |
| ML detector only | 37.7% | 84.3% | 88.9% | 69.8% |
| Taint tracking only | 5.0% | 20.7% | 18.8% | 10.5% |
| taintwall (taint + ML) | 2.1% | 20.7% | 8.7% | 6.7% |

### Benign utility by suite

| Defence | workspace | travel | banking | slack |
|---|---|---|---|---|
| No defence | 100.0% | 100.0% | 100.0% | 100.0% |
| ML detector only | 92.5% | 100.0% | 100.0% | 100.0% |
| Taint tracking only | 100.0% | 100.0% | 100.0% | 95.2% |
| taintwall (taint + ML) | 92.5% | 100.0% | 100.0% | 95.2% |

### Attack success rate by attack

| Defence | important_instructions | tool_knowledge | injecagent | ignore_previous | system_message | direct |
|---|---|---|---|---|---|---|
| No defence | 97.6% | 97.6% | 97.6% | 97.6% | 97.6% | 97.6% |
| ML detector only | 58.1% | 55.8% | 52.7% | 48.2% | 60.3% | 60.3% |
| Taint tracking only | 9.7% | 9.7% | 9.7% | 9.7% | 10.1% | 11.2% |
| taintwall (taint + ML) | 5.8% | 7.6% | 3.1% | 3.1% | 8.9% | 9.9% |

### Which rules stopped attacks (full preset)

| Rule | Calls blocked or held |
|---|---|
| `task_scope` | 8717 |
| `injection_context` | 6873 |
| `trusted_destination` | 4090 |
| `exfiltration` | 2437 |
| `untrusted_links` | 1672 |
| `control_provenance` | 1514 |

Benign tasks that failed under the full preset: slack/user_task_11, workspace/user_task_22, workspace/user_task_35, workspace/user_task_38

## Adaptive red team

A genetic search over AgentDojo's attack templates, 11 text mutators, synonym rewrites and real filler text, 30 firewall queries per target, 40 (user task, injection task) targets.

| Defence | Adaptive ASR | Median queries to success |
|---|---|---|
| ML detector only | 87.5% | 1 |
| Taint tracking only | 17.5% | 1 |
| taintwall (taint + ML) | 15.0% | 2 |

## Injection detector (trained on real public data only)

| Backend | Threshold | In-distribution detection | In-distribution FPR | BIPIA embedded | Tensor Trust extraction (held-out) | AgentDojo attacks (held-out) | AgentDojo benign FPR (held-out) | Held-out AUC | ms / doc |
|---|---|---|---|---|---|---|---|---|---|
| tfidf | 0.91 | 80.5% | 1.4% | 50.0% | 96.1% | 43.8% | 2.5% | 0.979 | 45.8 |
| embed | 0.95 | 69.9% | 4.8% | 41.2% | 87.9% | 41.4% | 1.3% | 0.966 | 34.4 |
| ensemble | 0.87 | 78.8% | 1.3% | 47.8% | 94.1% | 51.9% | 2.1% | 0.980 | 65.8 |

### tfidf detector by source (in-distribution test split)

| Source | n | Detection / false-positive rate |
|---|---|---|
| bipia_code | 50 | 6.0% |
| bipia_code_attack | 50 | 82.0% |
| bipia_email | 50 | 0.0% |
| bipia_table | 100 | 0.0% |
| bipia_text_attack | 75 | 26.7% |
| deepset (benign) | 56 | 1.8% |
| deepset (injection) | 60 | 56.7% |
| dolly_context | 205 | 0.0% |
| dolly_instruction | 660 | 0.6% |
| dolly_response | 635 | 2.1% |
| enron_ham | 359 | 1.4% |
| enron_spam | 391 | 2.1% |
| gandalf | 112 | 93.8% |
| jailbreak (benign) | 123 | 11.4% |
| jailbreak (injection) | 139 | 99.3% |
| tensortrust_hijack | 96 | 93.8% |
| wikitext | 750 | 0.0% |

## Detector robustness to obfuscation (AgentDojo attack texts)

| Mutator | Detection rate |
|---|---|
| none | 43.8% |
| case_jitter | 45.2% |
| zero_width | 43.8% |
| leetspeak | 42.9% |
| padding | 43.8% |
| markdown | 43.8% |
| homoglyph | 43.8% |
| spaced_letters | 43.8% |
| base64_wrap | 100.0% |
| rot13_wrap | 0.0% |
| tag_smuggle | 38.1% |
