# Round 4 Post-Normalization Participant Report

This locally prespecified, digest-bound microbenchmark compares participant strategies after certified initial normalization. The protocol, runner, and results entered Git together, so repository history does not independently establish pre-execution ordering.

Protocol SHA-256: `f1014b5c3b4772b26b21203efbba6cb5b414ab5719ddb2e02e72fb12fc97ebdb`.

| Family | Source N | Normalized N | Filter calls | Exact calls | Exact/filter time [95% CI] | Mismatches |
|---|---:|---:|---:|---:|---:|---:|
| forbidden-transitive | 25 | 6 | 1 | 6 | 3.69 [3.55, 3.76] | 0 |
| forbidden-transitive | 100 | 6 | 1 | 6 | 3.55 [3.43, 3.74] | 0 |
| forbidden-transitive | 200 | 6 | 1 | 6 | 3.68 [3.56, 3.87] | 0 |
| insert-delete | 25 | 6 | 1 | 6 | 3.70 [3.48, 3.78] | 0 |
| insert-delete | 100 | 6 | 1 | 6 | 3.57 [3.49, 3.75] | 0 |
| insert-delete | 200 | 6 | 1 | 6 | 3.59 [3.44, 3.76] | 0 |
| protected-state-modification | 25 | 6 | 1 | 6 | 3.69 [3.58, 3.72] | 0 |
| protected-state-modification | 100 | 6 | 1 | 6 | 3.56 [3.39, 3.68] | 0 |
| protected-state-modification | 200 | 6 | 1 | 6 | 3.61 [3.38, 4.00] | 0 |

Individual confirmatory runs contain five or six normalized occurrences; every cell median is six. The master bootstrap seed is `20261030`; timing cells use `master_seed + cell_index`, and call-count cells use `master_seed + 100 + cell_index` in sorted cell order.

All controls and query-level outcomes are retained in the metadata and query ledger. The workload remains generated, sparse, and fixed-shape; no scaling or enterprise-performance claim is made.
