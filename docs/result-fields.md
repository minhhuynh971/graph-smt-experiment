# Integrated Result Fields

Every raw integrated-pipeline row records:

| Field | Meaning |
|---|---|
| family | Safety-template family identifier |
| policy_size | Input occurrence count |
| graph_rejected | Rules excluded by a proved empty guard intersection |
| filtered_possible | Confirmed or inconclusive participants after filtering |
| exact_possible | Confirmed or inconclusive participants without filtering |
| participant_sets_equal | Equality of filtered and exact-all possible sets |
| filtered_analysis_ms | Wall time for graph plus remaining SMT checks |
| exact_analysis_ms | Wall time for exact checks of every occurrence |
| pipeline_ms | End-to-end repair, safety, and normalization wall time |
| rewrite_count | Source occurrences replaced by guard-negated branches |
| pre_permitted | Permitted request-monitor-state valuations before repair |
| post_permitted | Permitted valuations after repair and final normalization |
| authorization_loss | Pre-permitted valuations denied after repair |
| repair_monotonic | Whether every post-repair permit was permitted before repair |
| intended_guard_loss | Lost valuations inside the terminal guard |
| loss_outside_guard | Lost valuations outside the terminal guard |
| initial_normalization_removed | Redundant input occurrences removed before repair |
| final_normalization_removed | Redundant generated/current occurrences removed after repair |
| normalization_equivalent | Final policy equivalent to repaired policy |
| certificate_status | Closed typed certification outcome |
| policy_hash | SHA-256 binding the final analyzed policy |
| schema_hash | SHA-256 binding the finite typed schema |
| template_id | Compiled safety-template instance identifier |
| participant_ids | Semicolon-delimited confirmed participant identifiers |
| residual_witness_count | Residual prohibited witnesses retained in result |

Timing fields are instrumentation. They become paper evidence only under the
frozen confirmatory protocol.
