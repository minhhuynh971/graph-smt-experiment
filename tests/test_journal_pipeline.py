from __future__ import annotations

import csv
import json
from dataclasses import asdict
from itertools import product
from pathlib import Path

from abac_filter_verify.certificates import CertificationStatus, canonical_hash
from abac_filter_verify.dependencies import (
    ArtifactSupport,
    DependencyGraph,
    decide_reuse,
    validate_bound_reuse,
)
from abac_filter_verify.evaluate import policy_permits
from abac_filter_verify.graph import build_graph
from abac_filter_verify.monitor import (
    EventPattern,
    MonitorState,
    SafetyTemplate,
    TemplateFamily,
    TemplateCompilationError,
    compile_template,
    prohibited_two_event_trace,
)
from abac_filter_verify.normalize import (
    NormalizedPolicy,
    NormalizedRule,
    Predicate,
    PredicateOp,
    normalize_file,
)
from abac_filter_verify.oracles import graph_rule_ids
from abac_filter_verify.participants import (
    ParticipantResult,
    ParticipantStatus,
    analyze_participants,
    analyze_participants_incremental,
)
from abac_filter_verify.pipeline import run_multi_repair_pipeline, run_repair_pipeline
from abac_filter_verify.rewrite import (
    check_rewrite_fidelity,
    check_rewrite_fidelity_smt,
    strengthen_rule,
)
from abac_filter_verify.safety import SYSTEM_STATE_SCOPE, check_safety, observe_post_state
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side
from experiments.run_journal_validation import main as validation_main
from experiments.run_journal_confirmatory import frozen_protocol_config, require_protocol
from experiments.run_round2_validation import (
    CONTROL_CLASSES,
    correspondence,
    semantic_controls,
    scenario as round2_scenario,
    validate_config,
)
from independent_oracle import evaluate_graph_export, evaluate_policy, load_schema


def journal_schema() -> AttributeSchema:
    return AttributeSchema(
        (
            AttributeSpec("role", Side.USER, AttributeKind.CATEGORICAL, ("ta", "faculty")),
            AttributeSpec("resource", Side.OBJECT, AttributeKind.CATEGORICAL, ("draft", "archive")),
            AttributeSpec("seen_delete", Side.ENVIRONMENT, AttributeKind.BOOLEAN, (False, True)),
            AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, ("delete", "insert", "read")),
        ),
        "action",
    )


def eq(schema: AttributeSchema, attribute_id: str, value) -> Predicate:
    spec = schema.get(attribute_id)
    return Predicate(attribute_id, spec.side, spec.kind, PredicateOp.EQ, value)


def rule(identifier: str, permission: str, *predicates: Predicate) -> NormalizedRule:
    by_side = {
        Side.USER: tuple(item for item in predicates if item.side is Side.USER),
        Side.OBJECT: tuple(item for item in predicates if item.side is Side.OBJECT),
        Side.ENVIRONMENT: tuple(item for item in predicates if item.side is Side.ENVIRONMENT),
    }
    return NormalizedRule(
        identifier,
        ("fixture",),
        identifier,
        f"{identifier}:branch",
        by_side[Side.USER],
        by_side[Side.OBJECT],
        by_side[Side.ENVIRONMENT],
        permission,
    )


def fixture():
    schema = journal_schema()
    policy = NormalizedPolicy(
        "fixture-policy",
        (
            rule("delete-draft", "delete", eq(schema, "role", "ta"), eq(schema, "resource", "draft")),
            rule("insert-draft", "insert", eq(schema, "role", "ta"), eq(schema, "resource", "draft")),
            rule("faculty-read", "read", eq(schema, "role", "faculty")),
        ),
    )
    template = SafetyTemplate(
        "insert-after-delete",
        TemplateFamily.INSERT_DELETE,
        EventPattern("delete", (eq(schema, "resource", "draft"),)),
        EventPattern("insert", (eq(schema, "resource", "draft"),)),
        "seen_delete",
        ("resource",),
        ("action", "resource"),
        True,
    )
    return schema, policy, compile_template(template, schema)


def test_template_compiler_exposes_history_guard_and_transition():
    schema, _, monitor = fixture()
    assert monitor.initial_state is MonitorState.COLD
    delete = {"role": "ta", "resource": "draft", "seen_delete": False, "action": "delete"}
    insert = {"role": "ta", "resource": "draft", "seen_delete": True, "action": "insert"}
    armed = monitor.transition(MonitorState.COLD, delete, schema)
    assert armed is MonitorState.ARMED
    assert monitor.guard.matches(insert, schema)
    assert monitor.transition(armed, insert, schema) is MonitorState.BAD
    assert prohibited_two_event_trace(monitor.template, (delete, insert), schema)
    assert "binding-preserved" in monitor.validated_contract


def test_exact_compiler_rejects_missing_or_changed_binding_contract():
    schema, _, _ = fixture()
    protected = eq(schema, "resource", "draft")
    for template in (
        SafetyTemplate(
            "missing-binding", TemplateFamily.INSERT_DELETE,
            EventPattern("delete", (protected,)), EventPattern("insert", (protected,)),
            "seen_delete", (), ("action", "resource"), True,
        ),
        SafetyTemplate(
            "changed-binding", TemplateFamily.INSERT_DELETE,
            EventPattern("delete", (protected,)),
            EventPattern("insert", (eq(schema, "resource", "archive"),)),
            "seen_delete", ("resource",), ("action", "resource"), True,
        ),
        SafetyTemplate(
            "unobservable-binding", TemplateFamily.INSERT_DELETE,
            EventPattern("delete", (protected,)), EventPattern("insert", (protected,)),
            "seen_delete", ("resource",), ("action",), True,
        ),
    ):
        try:
            compile_template(template, schema)
        except TemplateCompilationError:
            pass
        else:
            raise AssertionError("malformed exact compiler contract was accepted")


def test_compiled_monitor_matches_independent_trace_language_oracle():
    schema, _, monitor = fixture()
    requests = tuple(
        {"role": role, "resource": resource, "seen_delete": False, "action": action}
        for role in ("ta", "faculty")
        for resource in ("draft", "archive")
        for action in ("delete", "insert", "read")
    )
    for first in requests:
        for second in requests:
            state = monitor.transition(monitor.initial_state, first, schema)
            state = monitor.transition(state, second, schema)
            expected = prohibited_two_event_trace(monitor.template, (first, second), schema)
            assert (state is MonitorState.BAD) == expected


def test_conservative_compilation_requires_named_loss_approval():
    schema, _, _ = fixture()
    protected = eq(schema, "resource", "draft")
    base = dict(
        id="conservative",
        family=TemplateFamily.INSERT_DELETE,
        prerequisite=EventPattern("delete", (protected,)),
        terminal=EventPattern("insert", (protected,)),
        history_attribute_id="seen_delete",
        binding_attribute_ids=("resource",),
        observable_attribute_ids=("action", "resource"),
        exact=False,
    )
    try:
        compile_template(SafetyTemplate(**base), schema)
    except TemplateCompilationError as error:
        assert "authorization-loss approval" in str(error)
    else:
        raise AssertionError("conservative template was accepted without loss approval")
    approved = compile_template(SafetyTemplate(
        **base,
        conservative_loss_approval="policy-owner-review-17",
    ), schema)
    assert "conservative-loss-approved:policy-owner-review-17" in approved.validated_contract


def test_system_state_scope_is_explicit_and_post_state_observation_is_tested():
    schema, _, monitor = fixture()
    assert SYSTEM_STATE_SCOPE == "request-and-generated-history-only"
    delete = {"role": "ta", "resource": "draft", "seen_delete": False, "action": "delete"}
    armed = monitor.transition(MonitorState.COLD, delete, schema)
    terminal_before_update = {
        "role": "ta", "resource": "archive", "seen_delete": True, "action": "insert"
    }
    assert monitor.transition(armed, terminal_before_update, schema) is MonitorState.ARMED
    assert observe_post_state(
        monitor, armed, terminal_before_update, {"resource": "draft"}, schema
    ) is MonitorState.BAD

    protected = eq(schema, "resource", "draft")
    requires_state = SafetyTemplate(
        "requires-state", TemplateFamily.INSERT_DELETE,
        EventPattern("delete", (protected,)), EventPattern("insert", (protected,)),
        "seen_delete", ("resource",), ("action", "resource"), True,
        requires_system_state=True,
    )
    try:
        compile_template(requires_state, schema)
    except TemplateCompilationError as error:
        assert "independent mutable system state" in str(error)
    else:
        raise AssertionError("unsupported independent system state was accepted")


def test_graph_prefilter_and_exact_participant_gate_agree():
    schema, policy, monitor = fixture()
    filtered = analyze_participants(policy, monitor.guard, schema, use_graph_filter=True)
    exact = analyze_participants(policy, monitor.guard, schema, use_graph_filter=False)
    filtered_possible = {item.rule_id for item in filtered if item.possible_participant}
    exact_possible = {item.rule_id for item in exact if item.possible_participant}
    assert filtered_possible == exact_possible == {"insert-draft"}
    assert {item.status for item in filtered if item.rule_id != "insert-draft"} == {
        ParticipantStatus.GRAPH_REJECTED
    }


def test_incremental_and_fresh_exact_participant_queries_agree():
    schema, policy, monitor = fixture()
    fresh = analyze_participants(policy, monitor.guard, schema, use_graph_filter=False)
    incremental = analyze_participants_incremental(policy, monitor.guard, schema)
    assert [(item.rule_id, item.status) for item in incremental] == [
        (item.rule_id, item.status) for item in fresh
    ]


def test_occurrence_local_rewrite_is_exact_over_finite_domain():
    schema, policy, monitor = fixture()
    source = next(item for item in policy.rules if item.id == "insert-draft")
    generated = strengthen_rule(source, monitor.guard, schema)
    assert generated
    assert check_rewrite_fidelity(source, generated, monitor.guard, schema)
    assert check_rewrite_fidelity_smt(source, generated, monitor.guard, schema)[0]
    assert all(item.id != source.id for item in generated)


def test_smt_rewrite_fidelity_returns_counterexample_for_bad_rewrite():
    schema, policy, monitor = fixture()
    source = next(item for item in policy.rules if item.id == "insert-draft")
    faithful, status, witness = check_rewrite_fidelity_smt(
        source,
        (source,),
        monitor.guard,
        schema,
    )
    assert not faithful
    assert status == "sat"
    assert "seen_delete" in witness


def test_rewrite_does_not_change_unselected_parallel_occurrence():
    schema, policy, monitor = fixture()
    unselected = next(item for item in policy.rules if item.id == "faculty-read")
    result = run_repair_pipeline(policy, schema, monitor)
    retained = next(item for item in result.repaired_policy.rules if item.id == "faculty-read")
    assert retained == unselected


def test_repair_pipeline_eliminates_covered_bad_prefix():
    schema, policy, monitor = fixture()
    before = check_safety(policy, schema, monitor)
    assert before.status is CertificationStatus.UNSAFE
    assert len(before.witness) == 2

    result = run_repair_pipeline(policy, schema, monitor)
    assert result.certificate.status is CertificationStatus.CERTIFIED_SAFE
    assert result.safety.status is CertificationStatus.CERTIFIED_SAFE
    assert result.certificate.participant_ids == ("insert-draft",)
    assert result.initial_normalization.final_equivalent
    assert result.final_normalization.final_equivalent
    assert result.processed_findings[0].outcome == "certified_safe"
    assert len(result.certificate.encoder_hash) == 64
    assert len(result.certificate.monitor_domain_hash) == 64
    assert result.certificate.formula_hashes
    assert len(result.certificate.rewrite_hash) == 64
    assert result.certificate.reachability_hash == canonical_hash(result.safety)


def test_pipeline_aborts_on_participant_inconclusive(monkeypatch):
    import importlib

    pipeline_module = importlib.import_module("abac_filter_verify.pipeline")
    schema, policy, monitor = fixture()
    monkeypatch.setattr(
        pipeline_module,
        "analyze_participants",
        lambda *_args, **_kwargs: (
            ParticipantResult("insert-draft", ParticipantStatus.INCONCLUSIVE, True, "unknown"),
        ),
    )
    result = run_repair_pipeline(policy, schema, monitor)
    assert result.certificate.status is CertificationStatus.PARTICIPANT_INCONCLUSIVE
    assert result.final_policy == result.normalized_policy
    assert result.processed_findings[0].outcome == "participant-inconclusive"


def test_pipeline_rejects_empty_and_unchanged_repairs(monkeypatch):
    import importlib

    pipeline_module = importlib.import_module("abac_filter_verify.pipeline")
    schema, policy, monitor = fixture()
    monkeypatch.setattr(pipeline_module, "analyze_participants", lambda *_args, **_kwargs: ())
    empty = run_repair_pipeline(policy, schema, monitor)
    assert empty.certificate.status is CertificationStatus.INTERNAL_ANALYSIS_FAILURE
    assert empty.processed_findings[0].outcome == "ineffective-no-participants"

    monkeypatch.undo()
    monkeypatch.setattr(
        pipeline_module,
        "rewrite_policy",
        lambda normalized, *_args, **_kwargs: (normalized, ()),
    )
    unchanged = run_repair_pipeline(policy, schema, monitor)
    assert unchanged.certificate.status is CertificationStatus.INTERNAL_ANALYSIS_FAILURE
    assert unchanged.processed_findings[0].outcome == "ineffective-unchanged"


def test_pipeline_records_already_safe_finding():
    schema, policy, monitor = fixture()
    safe_policy = NormalizedPolicy(
        "safe", tuple(item for item in policy.rules if item.permission != "insert")
    )
    result = run_repair_pipeline(safe_policy, schema, monitor)
    assert result.certificate.status is CertificationStatus.CERTIFIED_SAFE
    assert not result.rewrites
    assert result.processed_findings[0].outcome == "already-safe"


def test_certificate_record_matches_declared_required_fields():
    schema, policy, monitor = fixture()
    record = asdict(run_repair_pipeline(policy, schema, monitor).certificate)
    declared = json.loads(
        (Path(__file__).parents[1] / "schemas/certification-record.schema.json").read_text()
    )
    assert set(declared["required"]) == set(record)
    for field in (
        "policy_hash", "schema_hash", "encoder_hash", "monitor_domain_hash",
        "rewrite_hash", "reachability_hash",
    ):
        assert len(record[field]) == 64


def test_dependency_closure_and_conservative_fallback():
    graph = DependencyGraph((
        ("formula:r1", "query:q1"),
        ("query:q1", "certificate:c1"),
        ("formula:r2", "query:q2"),
    ))
    artifacts = {"query:q1", "query:q2", "certificate:c1"}
    decisions = {
        item.artifact_id: item
        for item in decide_reuse(artifacts, {"formula:r1"}, graph)
    }
    assert not decisions["query:q1"].reusable
    assert not decisions["certificate:c1"].reusable
    assert decisions["query:q2"].reusable

    fallback = decide_reuse(artifacts, {"formula:r1"}, None)
    assert all(not item.reusable and item.reason == "proof-support-unavailable" for item in fallback)


def test_certificate_reuse_requires_exact_hashes_and_revalidated_support():
    support = ArtifactSupport(
        "certificate:c1",
        "schema",
        "encoder",
        "monitor",
        (("formula:r1", "hash-r1"),),
    )
    common = {
        "schema_hash": "schema",
        "encoder_hash": "encoder",
        "monitor_domain_hash": "monitor",
        "current_formula_hashes": {"formula:r1": "hash-r1"},
    }
    assert validate_bound_reuse(support, **common, proof_revalidated=True).reusable
    stale = validate_bound_reuse(
        support,
        **{**common, "current_formula_hashes": {"formula:r1": "changed"}},
        proof_revalidated=True,
    )
    assert not stale.reusable
    assert stale.reason == "formula-hash-mismatch:formula:r1"
    unchecked = validate_bound_reuse(support, **common, proof_revalidated=False)
    assert not unchecked.reusable
    assert unchecked.reason == "proof-not-revalidated"


def test_validation_harness_covers_all_template_families(tmp_path):
    output = tmp_path / "raw.csv"
    metadata = tmp_path / "metadata.json"
    assert validation_main([
        "--sizes", "6",
        "--output", str(output),
        "--metadata", str(metadata),
    ]) == 0
    rows = output.read_text(encoding="utf-8").strip().splitlines()
    assert len(rows) == 4
    content = metadata.read_text(encoding="utf-8")
    assert '"all_certified_safe": true' in content
    assert '"no_loss_outside_guard": true' in content
    assert '"repair_monotonic": true' in content


def test_round2_family_bindings_are_distinct_and_oracles_agree():
    observed = set()
    for family in TemplateFamily:
        schema, policy, monitor = round2_scenario(family, 8, 0.5, "exact", 7)
        observed.add(monitor.template.binding_attribute_ids)
        assert correspondence(policy, schema)
    assert observed == {
        ("subject_id", "object_id"),
        ("origin_id", "intermediate_id"),
        ("protected_id", "state_id"),
    }


def test_round2_semantic_controls_are_complete_and_typed():
    ledger = semantic_controls()
    assert len(ledger) == 12
    assert [item["control_id"] for item in ledger] == [f"C{index:02d}" for index in range(1, 13)]
    assert all(item["control_class"] in CONTROL_CLASSES for item in ledger)
    assert all(item["expected_detector"] and item["alteration"] for item in ledger)
    assert all(item["passed"] is True and item["status"] == "pass" for item in ledger)
    by_id = {item["control_id"]: item for item in ledger}
    assert by_id["C08"]["alteration"] == "unstrengthened replacement fixture"
    assert by_id["C10"]["alteration"] == "missing rewrite branch fixture"
    assert by_id["C08"]["mechanism"] != by_id["C10"]["mechanism"]


def test_retained_round2_dependency_counts_are_simulated_and_complete():
    raw_path = Path(__file__).parents[1] / "results/round2_validation_raw.csv"
    with raw_path.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 54
    invalidated = [int(row["invalidated_artifacts"]) for row in rows]
    reused = [int(row["reused_artifacts"]) for row in rows]
    assert set(invalidated) == {2}
    assert set(reused) == {1}
    assert sum(invalidated) == 108
    assert sum(reused) == 54


def test_round2_config_rejects_unsupported_repetitions():
    valid = {"executions_per_structural_cell": 1}
    validate_config(valid)
    for invalid in ({"repetitions": 10, **valid}, {"executions_per_structural_cell": 2}):
        try:
            validate_config(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("unsupported Round 2 repetition design was accepted")


def test_frozen_protocol_rejects_tampering(tmp_path):
    source = Path(__file__).parents[1] / (
        "docs/protocols/journal-confirmatory-"
        "b1740dc722324edcfcc0e80e23ed372536011867dfe9c7dbec2e5e1b50c4eff7.md"
    )
    expected = source.stem.rsplit("-", 1)[-1]
    configured_path, configured_digest = frozen_protocol_config()
    assert configured_path == Path("docs/protocols") / source.name
    assert configured_digest == expected
    assert require_protocol(source, expected) == expected
    changed = tmp_path / source.name
    changed.write_bytes(source.read_bytes() + b"\nchanged\n")
    try:
        require_protocol(changed, expected)
    except ValueError as error:
        assert "protocol digest mismatch" in str(error)
    else:
        raise AssertionError("modified frozen protocol was accepted")


def test_deployment_conformance_inventory_is_complete_and_bounded():
    inventory = json.loads(
        (Path(__file__).parents[1] / "docs/deployment-conformance.json").read_text()
    )
    capabilities = {item["id"]: item for item in inventory["capabilities"]}
    assert set(capabilities) == {
        "complete-in-memory-policy-replacement",
        "fail-closed-analysis-result-handling",
        "persistent-atomic-publication",
        "persistent-rollback",
        "version-mismatch-recovery",
        "crash-recovery",
        "dependency-invalidation-and-reuse",
    }
    assert capabilities["complete-in-memory-policy-replacement"]["status"] == "implemented"
    assert capabilities["fail-closed-analysis-result-handling"]["status"] == "implemented"
    assert all(
        capabilities[key]["status"] == "contract-only"
        for key in (
            "persistent-atomic-publication", "persistent-rollback",
            "version-mismatch-recovery", "crash-recovery",
        )
    )
    assert capabilities["dependency-invalidation-and-reuse"]["status"] == "simulated"
    assert all(item["evidence"] and item["claim_boundary"] for item in capabilities.values())


def test_raw_xacml_and_serialized_graph_oracles_agree_exhaustively():
    root = Path(__file__).parents[1]
    xml_path = root / "data/typed/typed_accuracy.xml"
    schema_path = root / "data/typed/typed_accuracy.schema.json"
    schema = AttributeSchema.from_json(schema_path)
    policy = normalize_file(xml_path, schema)
    graph = build_graph(policy)
    plain_schema = load_schema(schema_path)
    export = {
        "conditions": [
            {
                "id": item.id,
                "predicate": {
                    "attribute_id": item.predicate.attribute_id,
                    "op": item.predicate.op.value,
                    "value": item.predicate.value,
                },
            }
            for item in graph.conditions
        ],
        "gates": [
            {"id": item.id, "condition_ids": list(item.condition_ids)}
            for item in graph.gates
        ],
        "rules": [
            {
                "id": item.id,
                "permission": item.permission,
                "user_gate_id": item.user_gate_id,
                "object_gate_id": item.object_gate_id,
                "environment_gate_id": item.environment_gate_id,
            }
            for item in graph.rules
        ],
    }
    ids = tuple(item.id for item in schema.attributes)
    for values in product(*(item.domain for item in schema.attributes)):
        request = dict(zip(ids, values))
        assert evaluate_policy(xml_path, schema_path, request) == policy_permits(
            policy, request, schema
        )
        assert evaluate_graph_export(export, request, plain_schema) == graph_rule_ids(
            graph, request, schema
        )


def test_inconclusive_participant_remains_possible():
    class UnknownSolver:
        def set(self, **_kwargs):
            return None

        def add(self, *_args):
            return None

        def check(self):
            import z3
            return z3.unknown

    schema, policy, monitor = fixture()
    results = analyze_participants(
        policy,
        monitor.guard,
        schema,
        use_graph_filter=False,
        solver_factory=UnknownSolver,
    )
    assert all(item.status is ParticipantStatus.INCONCLUSIVE for item in results)
    assert all(item.possible_participant for item in results)


def test_multiple_templates_are_repaired_and_rechecked():
    schema = AttributeSchema(
        (
            AttributeSpec("role", Side.USER, AttributeKind.CATEGORICAL, ("ta",)),
            AttributeSpec("resource", Side.OBJECT, AttributeKind.CATEGORICAL, ("draft",)),
            AttributeSpec("seen_delete", Side.ENVIRONMENT, AttributeKind.BOOLEAN, (False, True)),
            AttributeSpec("seen_observe", Side.ENVIRONMENT, AttributeKind.BOOLEAN, (False, True)),
            AttributeSpec(
                "action",
                Side.ACTION,
                AttributeKind.CATEGORICAL,
                ("delete", "insert", "observe", "modify"),
            ),
        ),
        "action",
    )
    common = (eq(schema, "role", "ta"), eq(schema, "resource", "draft"))
    policy = NormalizedPolicy(
        "multi",
        tuple(
            rule(action, action, *common)
            for action in ("delete", "insert", "observe", "modify")
        ),
    )
    monitors = (
        compile_template(SafetyTemplate(
            "id",
            TemplateFamily.INSERT_DELETE,
            EventPattern("delete", (eq(schema, "resource", "draft"),)),
            EventPattern("insert", (eq(schema, "resource", "draft"),)),
            "seen_delete",
            ("resource",),
            ("action", "resource"),
            True,
        ), schema),
        compile_template(SafetyTemplate(
            "psm",
            TemplateFamily.PROTECTED_STATE_MODIFICATION,
            EventPattern("observe", (eq(schema, "resource", "draft"),)),
            EventPattern("modify", (eq(schema, "resource", "draft"),)),
            "seen_observe",
            ("resource",),
            ("action", "resource"),
            True,
        ), schema),
    )
    result = run_multi_repair_pipeline(policy, schema, monitors)
    assert result.certificate.status is CertificationStatus.CERTIFIED_SAFE
    assert len(result.steps) == 2
    assert all(item.status is CertificationStatus.CERTIFIED_SAFE for _, item in result.final_safety)
