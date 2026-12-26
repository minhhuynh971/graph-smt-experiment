# Round 4 Normalized-Participant Protocol Interpretation Addendum

This addendum interprets the immutable protocol at
`round4-normalized-participant-f1014b5c3b4772b26b21203efbba6cb5b414ab5719ddb2e02e72fb12fc97ebdb.md`.
It does not modify that digest-bearing file or the retained raw results.

## Temporal provenance

The protocol, runner, and result files first entered repository history
together in commit `2d11fc03deb122364b545c6d8cf187996544302b`. The protocol
digest proves the bytes accepted by the runner. The metadata records that the
design was specified before execution, but Git history does not independently
establish that ordering. The supported description is therefore **locally
prespecified and digest-bound according to retained metadata**, rather than an
externally auditable prospective registration.

## Bootstrap seed derivation

The master bootstrap seed is `20261030`. For cells sorted by `(family,
source_size)`, zero-based `cell_index` is applied as follows:

- timing-ratio interval seed: `20261030 + cell_index`;
- call-count-ratio interval seed: `20261030 + 100 + cell_index`.

Every interval uses 10,000 percentile-bootstrap resamples. These offsets are
part of the implemented deterministic procedure; the retained intervals are
not recomputed in this addendum.

## Empirical scope

Individual confirmatory runs normalize to five or six analyzed occurrences;
all nine cell medians are six, and one occurrence reaches SMT under the graph
filter in every run. The study is a narrow-shape sparse-workload
microbenchmark. The source-size axis checks stability of the
source-to-normalized-stage interface; it does not vary analyzed
post-normalization size or participant density and is not a scaling study.
