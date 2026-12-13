# Eval results: `test-local`

Split: **test** · model: **ollama** · systems run on the same recordings.

| System | tactic_acc | tech_top1_strict | tech_top3_strict | tech_top1_lenient | tech_top3_lenient | tool_calls | tokens_in | latency_s | errors | n |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S (Sigma tags) | 50.0% | 25.0% | 50.0% | 35.0% | 60.0% | 0.0 | 0.0 | 0.0 | 0 | 20 |
| C (v1 fixed pipeline) | 45.0% | 30.0% | 30.0% | 30.0% | 30.0% | 14.15 | 3389.75 | 17.155 | 0 | 20 |
| P (Single prompt) | 45.0% | 0.0% | 0.0% | 10.0% | 10.0% | 0.0 | 8985.75 | 27.788 | 0 | 20 |
| A (Agent) | 25.0% | 0.0% | 5.0% | 5.0% | 10.0% | 8.7 | 23410.75 | 67.074 | 3 | 20 |

Lenient technique match accepts a parent for a sub-technique and vice versa, never a sibling (T1003 matches T1003.001). S reads the Sigma rules' ATT&CK tags; no other system sees them.
