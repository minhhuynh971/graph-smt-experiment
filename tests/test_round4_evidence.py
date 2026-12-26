from __future__ import annotations

import ast
import csv
import hashlib
import json
import math
import statistics
from collections import defaultdict
from itertools import product
from pathlib import Path

import pytest

from abac_filter_verify.monitor import (
    EventPattern, MonitorState, SafetyTemplate, TemplateFamily, compile_template,
)
from abac_filter_verify.normalize import Predicate, PredicateOp
from abac_filter_verify.schema import AttributeKind, AttributeSchema, AttributeSpec, Side
from experiments.run_round4_normalized_participant import main as round4_main
from experiments.run_round4_normalized_participant import load_config
from independent_oracle import TraceOracleError, evaluate_trace


ROOT = Path(__file__).parents[1]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_historic_protocol_deviations_and_reconciliation_are_complete():
    deviations = json.loads((ROOT / "docs/journal-confirmatory-deviations.json").read_text())
    schema = json.loads((ROOT / "schemas/journal-confirmatory-deviations.schema.json").read_text())
    assert deviations["schema"] == schema["properties"]["schema"]["const"]
    rows = deviations["requirements"]
    assert [row["id"] for row in rows] == [f"P{index:02d}" for index in range(1, 16)]
    assert {row["status"] for row in rows} <= {"satisfied", "partial", "missing", "not-applicable"}
    assert all(row["requirement"] and row["interpretive_impact"] and row["corrective_action"] for row in rows)
    assert all(row["evidence"] for row in rows if row["status"] == "satisfied")
    for row in rows:
        for evidence in row["evidence"]:
            assert (ROOT / evidence).is_file()

    reconciliation = json.loads(
        (ROOT / "docs/protocols/journal-confirmatory-historic-reconciliation.json").read_text()
    )
    recovered = ROOT / reconciliation["recovered_path"]
    assert digest(recovered) == reconciliation["recovered_sha256"]
    assert reconciliation["recovered_sha256"] == reconciliation["historic_recorded_sha256"]
    assert digest(ROOT / "docs/empirical-protocol.md") == reconciliation["current_mutable_path_sha256"]
    assert len(reconciliation["recovery_commit"]) == 40


def production_fixture(family: TemplateFamily, exact: bool = True):
    actions = {
        TemplateFamily.INSERT_DELETE: ("delete", "insert", "read"),
        TemplateFamily.FORBIDDEN_TRANSITIVE: ("source-hop", "target-hop", "read"),
        TemplateFamily.PROTECTED_STATE_MODIFICATION: ("observe", "modify", "read"),
    }[family]
    schema = AttributeSchema((
        AttributeSpec("actor", Side.USER, AttributeKind.CATEGORICAL, ("owner", "guest")),
        AttributeSpec("object", Side.OBJECT, AttributeKind.ORDINAL, (0, 1, 2)),
        AttributeSpec("group", Side.OBJECT, AttributeKind.HIERARCHICAL, ("Staff", "Faculty", "Professor"), (("Faculty", "Staff"), ("Professor", "Faculty"))),
        AttributeSpec("history", Side.ENVIRONMENT, AttributeKind.BOOLEAN, (False, True)),
        AttributeSpec("action", Side.ACTION, AttributeKind.CATEGORICAL, actions),
    ), "action")
    object_spec = schema.get("object")
    group_spec = schema.get("group")
    object_predicate = Predicate(
        "object", Side.OBJECT, object_spec.kind,
        PredicateOp.EQ if exact else PredicateOp.GE, 1,
    )
    group_predicate = Predicate("group", Side.OBJECT, group_spec.kind, PredicateOp.IN_SUBTREE, "Staff")
    template = SafetyTemplate(
        f"round4:{family.value}:{exact}", family,
        EventPattern(actions[0], (object_predicate, group_predicate)),
        EventPattern(actions[1], (object_predicate, group_predicate)),
        "history", ("object",), ("action", "object", "group"), exact,
        "round4-test-loss-review" if not exact else "",
    )
    return schema, compile_template(template, schema)


def neutral_case(schema, monitor, trace):
    return {
        "schema": "trace-template-case/1.0",
        "action_id": schema.action_id,
        "attributes": [
            {
                "id": spec.id,
                "kind": spec.kind.value,
                "domain": list(spec.domain),
                **({"parents": [list(edge) for edge in spec.parents]} if spec.parents else {}),
            }
            for spec in schema.attributes
        ],
        "template": {
            "family": monitor.template.family.value,
            "exact": monitor.template.exact,
            "binding_attribute_ids": list(monitor.template.binding_attribute_ids),
            "prerequisite": {
                "action": monitor.template.prerequisite.permission,
                "predicates": [
                    {"attribute_id": item.attribute_id, "op": item.op.value, "value": item.value}
                    for item in monitor.template.prerequisite.predicates
                ],
            },
            "terminal": {
                "action": monitor.template.terminal.permission,
                "predicates": [
                    {"attribute_id": item.attribute_id, "op": item.op.value, "value": item.value}
                    for item in monitor.template.terminal.predicates
                ],
            },
        },
        "trace": trace,
    }


def test_neutral_trace_oracle_agrees_with_all_compiled_families():
    for family in TemplateFamily:
        schema, monitor = production_fixture(family)
        action_domain = schema.get("action").domain
        events = [
            {"actor": actor, "object": obj, "group": group, "history": False, "action": action}
            for actor, obj, group, action in product(
                ("owner", "guest"), (0, 1, 2), ("Staff", "Professor"), action_domain
            )
        ]
        for first in events:
            for second in events:
                state = monitor.transition(MonitorState.COLD, first, schema)
                state = monitor.transition(state, second, schema)
                oracle = evaluate_trace(neutral_case(schema, monitor, [first, second]), semantics="compiled")
                assert (state is MonitorState.BAD) == oracle
                assert oracle == evaluate_trace(
                    neutral_case(schema, monitor, [first, second]), semantics="declared"
                )


def test_neutral_trace_oracle_exposes_conservative_false_blocking_and_mutations():
    schema, monitor = production_fixture(TemplateFamily.INSERT_DELETE, exact=False)
    prerequisite = {"actor": "owner", "object": 1, "group": "Professor", "history": False, "action": "delete"}
    terminal = {"actor": "owner", "object": 2, "group": "Professor", "history": True, "action": "insert"}
    case = neutral_case(schema, monitor, [prerequisite, terminal])
    assert not evaluate_trace(case, semantics="declared")
    assert evaluate_trace(case, semantics="compiled")

    changed_action = json.loads(json.dumps(case))
    changed_action["template"]["terminal"]["action"] = "read"
    assert not evaluate_trace(changed_action, semantics="compiled")
    changed_hierarchy = json.loads(json.dumps(case))
    changed_hierarchy["attributes"][2]["parents"] = [["Staff", "Faculty"], ["Faculty", "Professor"]]
    assert not evaluate_trace(changed_hierarchy, semantics="compiled")
    malformed = json.loads(json.dumps(case))
    del malformed["trace"][0]["object"]
    try:
        evaluate_trace(malformed)
    except TraceOracleError:
        pass
    else:
        raise AssertionError("malformed trace was accepted")

    source = (ROOT / "independent_oracle/trace_language_oracle.py").read_text()
    imported = {
        alias.name for node in ast.walk(ast.parse(source))
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert not any(name.startswith("abac_filter_verify") for name in imported)


def test_round4_normalized_participant_runner_records_pipeline_stage(tmp_path):
    protocol = ROOT / "docs/protocols/round4-normalized-participant-f1014b5c3b4772b26b21203efbba6cb5b414ab5719ddb2e02e72fb12fc97ebdb.md"
    config = {
        "schema": "round4-normalized-participant-config/1.0",
        "protocol_path": str(protocol),
        "protocol_sha256": digest(protocol),
        "sizes": [6],
        "warmup_seed": -1,
        "confirmatory_seeds": [1000],
        "order_seed": 20261029,
        "bootstrap_seed": 20261030,
        "bootstrap_resamples": 100,
        "query_timeout_ms": 10000,
        "wall_timeout": "unsupported",
        "memory_limit": "unsupported",
    }
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config))
    paths = {name: tmp_path / name for name in ("runs.csv", "queries.csv", "summary.csv", "metadata.json", "report.md")}
    assert round4_main([
        "--config", str(config_path), "--runs", str(paths["runs.csv"]),
        "--queries", str(paths["queries.csv"]), "--summary", str(paths["summary.csv"]),
        "--metadata", str(paths["metadata.json"]), "--report", str(paths["report.md"]),
    ]) == 0
    with paths["runs.csv"].open(newline="") as handle:
        runs = list(csv.DictReader(handle))
    with paths["queries.csv"].open(newline="") as handle:
        queries = list(csv.DictReader(handle))
    assert len(runs) == 6
    assert all(row["normalized_policy_hash"] == row["pipeline_normalized_policy_hash"] for row in runs)
    assert all(row["participant_sets_equal"] == "True" for row in runs)
    assert {row["strategy"] for row in queries} == {"filtered", "exact-all", "exact-incremental"}
    assert all(row["rule_id"] and row["elapsed_ms"] for row in queries)


def test_round4_normalized_participant_rejects_protocol_tampering(tmp_path):
    protocol = tmp_path / "protocol.md"
    protocol.write_text("frozen protocol\n", encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "protocol_path": str(protocol),
        "protocol_sha256": "0" * 64,
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="protocol digest mismatch"):
        load_config(config)


def test_retained_round4_results_reconcile_with_raw_rows_and_metadata():
    result_dir = ROOT / "results"
    runs_path = result_dir / "round4_normalized_participant_runs.csv"
    queries_path = result_dir / "round4_normalized_participant_queries.csv"
    summary_path = result_dir / "round4_normalized_participant_summary.csv"
    metadata = json.loads(
        (result_dir / "round4_normalized_participant_metadata.json").read_text()
    )
    with runs_path.open(newline="") as handle:
        runs = list(csv.DictReader(handle))
    with queries_path.open(newline="") as handle:
        queries = list(csv.DictReader(handle))
    with summary_path.open(newline="") as handle:
        summary = list(csv.DictReader(handle))

    confirmatory = [row for row in runs if row["phase"] == "confirmatory"]
    assert len(runs) == metadata["run_rows"] == 99
    assert len(confirmatory) == 90
    assert len(queries) == metadata["query_rows"] == 1773
    assert len(summary) == 9
    assert {row["normalized_occurrences"] for row in confirmatory} == {"5", "6"}
    assert sum(row["normalized_occurrences"] == "5" for row in confirmatory) == 3
    assert all(row["participant_sets_equal"] == "True" for row in confirmatory)
    assert all(row["filtered_smt_calls"] == "1" for row in confirmatory)
    assert all(
        row["exact_smt_calls"] == row["normalized_occurrences"]
        for row in confirmatory
    )
    assert all(row["unknown_or_timeout"] == "0" for row in confirmatory)
    exact_calls = sum(int(row["exact_smt_calls"]) for row in confirmatory)
    filtered_calls = sum(int(row["filtered_smt_calls"]) for row in confirmatory)
    assert exact_calls == 537
    assert filtered_calls == 90
    assert exact_calls - filtered_calls == 447

    grouped = defaultdict(list)
    for row in confirmatory:
        grouped[(row["family"], row["source_size"])].append(row)
    for row in summary:
        retained = grouped[(row["family"], row["source_size"])]
        assert len(retained) == int(row["repetitions"]) == 10
        assert statistics.median(float(item["normalized_occurrences"]) for item in retained) == float(row["normalized_occurrences"])
        assert statistics.median(float(item["filtered_smt_calls"]) for item in retained) == float(row["median_filtered_smt_calls"])
        assert statistics.median(float(item["exact_smt_calls"]) for item in retained) == float(row["median_exact_smt_calls"])
        assert math.isclose(
            statistics.median(float(item["exact_over_filtered_time"]) for item in retained),
            float(row["median_exact_over_filtered_time"]),
            rel_tol=0,
            abs_tol=1e-9,
        )

    assert digest(runs_path) == metadata["runs_sha256"]
    assert digest(queries_path) == metadata["queries_sha256"]
    assert digest(summary_path) == metadata["summary_sha256"]


def test_promoted_evidence_packages_name_existing_rows_and_context():
    traceability = json.loads(
        (ROOT / "docs/evidence-package-traceability.json").read_text()
    )
    assert traceability["schema"] == "evidence-package-traceability/1.0"
    packages = traceability["packages"]
    assert {package["id"] for package in packages} == {
        "round2-structural-validation",
        "round4-post-normalization-participant",
        "historic-pre-normalization-participant",
        "integrated-journal-validation",
    }
    for package in packages:
        observed_fields = set()
        for relative in package["raw_artifacts"]:
            path = ROOT / relative
            assert path.is_file(), (package["id"], relative)
            with path.open(newline="", encoding="utf-8") as handle:
                observed_fields.update(next(csv.reader(handle)))
        assert set(package["raw_fields"]) <= observed_fields
        for paths in package["associated_artifacts"].values():
            for relative in paths:
                assert (ROOT / relative).is_file(), (package["id"], relative)
        assert package["package_level_fields"]


def test_retained_studies_have_study_specific_execution_controls():
    round2_config = json.loads((ROOT / "docs/round2-study-config.json").read_text())
    assert round2_config["executions_per_structural_cell"] == 1
    round2_source = (ROOT / "experiments/run_round2_validation.py").read_text()
    run_case = next(
        node for node in ast.parse(round2_source).body
        if isinstance(node, ast.FunctionDef) and node.name == "run_case"
    )
    observed = []
    for statement in run_case.body:
        if not isinstance(statement, ast.Assign) or not isinstance(statement.value, ast.Call):
            continue
        call = statement.value
        if not isinstance(call.func, ast.Name) or call.func.id != "timed":
            continue
        targets = statement.targets[0]
        assert isinstance(targets, ast.Tuple)
        assert isinstance(targets.elts[0], ast.Name)
        assert isinstance(call.args[0], ast.Name)
        assert isinstance(call.args[3], ast.Constant)
        observed.append((targets.elts[0].id, call.args[0].id, call.args[3].value))
    assert observed == [
        ("original_filtered", "policy", True),
        ("filtered", "normalized", True),
        ("exact", "normalized", False),
    ]

    round4_config = json.loads(
        (ROOT / "docs/round4-normalized-participant-config.json").read_text()
    )
    assert round4_config["warmup_seed"] == -1
    assert len(round4_config["confirmatory_seeds"]) == 10
    with (ROOT / "results/round4_normalized_participant_runs.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        round4_rows = list(csv.DictReader(handle))
    assert sum(row["phase"] == "warmup" for row in round4_rows) == 9
    assert sum(row["phase"] == "confirmatory" for row in round4_rows) == 90
    assert len({row["strategy_order"] for row in round4_rows}) > 1

    with (ROOT / "results/journal_confirmatory_raw.csv").open(
        newline="", encoding="utf-8"
    ) as handle:
        historic_rows = list(csv.DictReader(handle))
    assert {row["phase"] for row in historic_rows} == {
        "warmup", "pilot", "confirmatory"
    }
    assert len({row["strategy_order"] for row in historic_rows}) > 1


def test_retained_historic_policy_evolution_ranges_reconcile():
    result_dir = ROOT / "results"
    with (result_dir / "journal_confirmatory_raw.csv").open(newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if row["phase"] == "confirmatory"]
    table_values = json.loads((result_dir / "journal_table_values.json").read_text())

    assert len(rows) == 95
    for field in (
        "after_initial_normalization",
        "after_repair",
        "final_occurrences",
        "final_only_occurrences",
    ):
        observed = {int(row[field]) for row in rows}
        assert observed == {5, 6}
        assert observed == set(table_values["table8"][field])
    assert sum(row["final_occurrences"] == "5" for row in rows) == 3
    assert sum(row["final_occurrences"] == "6" for row in rows) == 92
