# Round 4 Post-Normalization Participant Protocol

Status: **prospectively frozen before execution**.

## Question and unit

The study asks whether graph-prefiltered participant analysis reduces exact
participant queries at the stage used by the integrated pipeline: after
certified initial normalization. One paired unit is a generated policy,
schema, exact template, family, size, and fixed seed.

## Design

- Families: insert-delete, forbidden-transitive, and protected-state modification.
- Source sizes: 25, 100, and 200 occurrences.
- Warmup: seed -1 per cell, retained and excluded.
- Confirmatory repetitions: seeds 1000 through 1009 per cell.
- Strategies: graph-filtered fresh SMT, exact-all fresh SMT, and exact-all
  incremental push/pop SMT.
- Strategy order is randomized within each paired unit with seed 20261029.
- Every strategy receives the exact normalized policy returned by the same
  certified deletion procedure used by `run_repair_pipeline`.

## Controls

- Z3 query timeout: 10000 ms, set on every exact query.
- Worker wall timeout and memory isolation are not implemented in this
  in-process reference runner and are recorded as `unsupported`; no enforced
  wall-time or memory-limit claim is made.
- Python, Z3, platform, machine, CPU count, policy/schema/guard hashes,
  protocol hash, and result hashes are retained.

## Outcomes

Primary correctness outcome: equality of possible-participant sets between
filtered and both exact strategies. Any mismatch is a failure and retains the
complete query rows.

Primary performance outcomes: paired exact-all/filter total-time ratio and
paired exact-all/filter SMT-call ratio on the normalized policy. Report cell
medians and seed-stratified percentile-bootstrap 95% intervals using 10000
resamples with seed 20261030.

Every occurrence produces a query-ledger row with strategy, occurrence id,
filter or solver status, solver status, elapsed time, witness availability,
timeout classification, and policy/schema/guard hashes. `unknown` and timeout
remain explicit outcomes and are never discarded or replaced by a limit.

## Interpretation

The result measures generated sparse fixtures after normalization. It does not
estimate enterprise performance. The historic 95-run unreduced comparison is
retained separately as a pre-normalization ablation.
