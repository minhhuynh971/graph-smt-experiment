# Frozen Pilot-to-Confirmatory Protocol

Status: **protocol definition only**. The committed journal validation rows are
correctness/instrumentation checks and are not confirmatory observations.

## Analysis units

- Correctness unit: one policy, schema, template instance, and fixed seed.
- Performance unit: a paired run of the complete configuration and its named
  baseline on the same unit, process, machine, timeout, and trial position.
- Authorization unit: one request-monitor-state valuation in the declared
  finite domain.

## Primary outcomes

1. Participant-filter false rejection count. Any value above zero is a
   correctness failure and is reported individually; it is never averaged
   away.
2. Residual covered bad-prefix count after repair. Any value above zero is a
   correctness failure.
3. Authorization loss outside the compiled terminal guard. Any value above
   zero is a locality failure.
4. Paired total-runtime ratio for graph-filtered versus exact-all analysis.

Secondary outcomes are SMT calls, solver time, graph time, certificate reuse,
occurrence/DNF growth, false blocking from conservative history, and final
normalization cost.

## Pilot

The pilot uses ten fixed, published seeds per generated design cell. Pilot
observations are excluded from confirmatory estimates. For each performance
contrast, calculate the sample standard deviation `s` of the paired
log-runtime ratio after documented warm-up.

The number of confirmatory repetitions is fixed by:

```text
n = min(50, max(10, ceil((1.96 * s / 0.10)^2)))
```

The target is a normal-approximation 95% interval half-width of 0.10 on the
paired log-ratio. A cell that reaches the cap is reported as precision-limited;
the cap is not extended after inspecting confirmatory outcomes.

## Confirmatory analysis

- Report the median paired runtime ratio and a seed-stratified percentile
  bootstrap 95% confidence interval using 10,000 resamples and a fixed
  published bootstrap seed.
- Report paired call-count and solver-time ratios with the same estimator.
- Report correctness outcomes as exact counts with complete failing-case
  identifiers and witnesses.
- Report authorization loss as counts and proportions over the exact declared
  request-monitor-state domain.
- Apply Holm correction within each family of secondary performance contrasts.
- Treat timeout and solver `unknown` as explicit outcomes. Do not substitute
  the timeout limit as a completed runtime or discard the run.
- Keep exploratory models and plots in a separate namespace and label them
  exploratory.

## Execution controls

- Pin Python, Z3, package versions, hardware description, CPU governor where
  observable, memory limit, and timeout.
- Use one importer and encoder across compared configurations.
- Record warm-up runs separately and exclude them by rule.
- Randomize configuration order within each seed using a retained order seed.
- Retain every raw row, policy/configuration hash, query class, occurrence or
  constraint identifier, status, elapsed time, and witness availability.
- Freeze this file and its hash before the confirmatory run.

## Round 2 extension (frozen before execution)

The original sparse study remains unchanged.  The Round 2 extension answers
the second review's decision-bearing questions with a separate namespace and
does not replace the original raw rows.

### Design factors

- Analysis point: original policy and post-initial-normalization policy.
- Guard-intersection density: 0.10, 0.50, and 0.90.
- Template family: insert-delete, forbidden transitivity, and protected-state
  modification, each with a distinct binding tuple.
- History abstraction: exact singleton binding and conservative aggregated
  binding.
- Rewrite growth: terminal guards whose finite complement yields one or more
  generated branches.
- Dependency handling: conservative fresh reconstruction and hash-bound,
  proof-revalidated reuse.

The primary Round 2 comparison is filtered versus exact-all participant
analysis on the same post-normalization policy.  Original-policy results are
reported only as a prefilter stress test.  The study reports false blocking
for conservative histories against a concrete-binding oracle, participant-set
agreement, DNF growth, dependency closure/reuse counts, authorization loss,
and residual witnesses.

### Round 2 execution controls

The fixed configuration is `docs/round2-study-config.json`.  Every row records
the protocol and configuration hashes, seed, family, density, abstraction,
policy size, timeout, and environment identifier.  CPU model, logical CPU
count, governor status when readable, memory limit, Python, Z3, platform, and
dependency-lock hash are recorded in metadata.  Missing platform fields are
reported as `unavailable`, never inferred.

All planned rows are retained.  A solver unknown, timeout, failed invariant,
or surviving decision-bearing mutant blocks promotion of the expanded study.
