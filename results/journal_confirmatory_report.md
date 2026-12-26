# Journal Confirmatory Study Report

The frozen protocol SHA-256 is
`b1740dc722324edcfcc0e80e23ed372536011867dfe9c7dbec2e5e1b50c4eff7`. The study retained nine warmups and 90 pilot
observations, then excluded both from 95 confirmatory observations across
three template families and policy sizes 25, 100, and 200. The pilot rule
selected 10, 15 repetitions across the nine cells.

## Decision-bearing results

- Participant-filter false rejections: **0/95**
- Residual covered witnesses: **0/95**
- Authorization loss outside the terminal guard: **0/95**
- Solver `unknown` or timeout: **0/95**
- Final `CERTIFIED_SAFE`: **95/95**
- Participant SMT calls: **95 filtered versus 10,250 exact-all**
- Overall median fresh-exact/filter runtime ratio: **41.87**
- Cell-level median ratio range: **11.41–78.57**
- Median fresh exact-all time: **62.118 ms**
- Median push/pop exact-all time: **6.350 ms**
- Median graph-prefiltered time: **1.510 ms**
- Guard-local authorization loss: **1 guarded valuation per case**
- Whole-rule deletion loss: **2 valuations per case**, including **1 declared
  must-allow valuation**

The strong filter ratio follows directly from the constructed sparse workload:
only one terminal participant survives the action and attribute screen. It
must not be generalized to policies with dense guard intersection.

## Policy evolution

For initial sizes 25, 100, and 200, initial normalization produced
5 or 6 distinct occurrences, repair produced
5 or 6, and the final policies contained
5 or 6. Final normalization removed no additional
occurrence. In the final-only ablation, the larger policy passed through repair
and was then reduced to the same range; without normalization it retained its
original occurrence count.

## Files

- `journal_confirmatory_raw.csv`: warmup, pilot, and confirmatory observations
- `journal_confirmatory_summary.csv`: nine confirmatory cell summaries and
  bootstrap intervals
- `journal_confirmatory_metadata.json`: environment, seeds, protocol hash,
  repetition decisions, result hashes, and invariant totals
