#!/usr/bin/env python3
"""Canonical launcher for corpus generation and retained paper studies."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
XACBENCH = ROOT / "tools" / "xacbench"
OUTPUTS = {
    "xacbench": ROOT / "output" / "xacbench",
    "paper-studies": ROOT / "output" / "paper-studies",
}
RETAINED = (
    ROOT / "results",
    ROOT / "docs" / "protocols",
    ROOT.parent / "journal-paper",
)
SAFETY_FAMILIES = ("insert-delete", "forbidden-transitive", "protected-state-modification")
STUDIES: dict[str, dict[str, Any]] = {
    "corpus-scaling": {"module": "run_corpus_scaling", "cost": "high", "description": "Generated 100/1000-rule scaling and initial-cleanup ablation"},
    "accuracy": {"module": "run_accuracy", "cost": "low", "description": "Typed accuracy harness"},
    "scaling": {"module": "generate_scaling", "cost": "low", "description": "Generate flat historical benchmark datasets"},
    "benchmarks": {"module": "run_benchmarks", "cost": "medium", "description": "Historical repeated flat-manifest benchmark"},
    "journal-validation": {"module": "run_journal_validation", "cost": "low", "description": "Journal integrated validation harness"},
    "journal-confirmatory": {"module": "run_journal_confirmatory", "cost": "high", "description": "Frozen confirmatory study; retains protocol hash checks"},
    "round2-validation": {"module": "run_round2_validation", "cost": "high", "description": "Round 2 validation; unsupported where /proc/cpuinfo is absent"},
    "round4-participant": {"module": "run_round4_normalized_participant", "cost": "high", "description": "Round 4 normalized participant study"},
    "composition": {"artifact": "composition-cases", "cost": "low", "description": "Frozen composition cases in an isolated artifact copy"},
    "scale-sessions": {"artifact": "scale-sessions-local-run", "cost": "high", "description": "Frozen three-session study in an isolated artifact copy"},
}


class WorkflowError(RuntimeError):
    pass


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def tree_hashes(path: Path) -> dict[str, str]:
    excluded = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git"}
    return {
        str(item.relative_to(path)): digest(item)
        for item in sorted(path.rglob("*"))
        if item.is_file() and not excluded.intersection(item.parts) and item.suffix not in {".pyc", ".pyo"}
    }


def parse_properties(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        separator = next((i for i, char in enumerate(line) if char in "=:"), None)
        if separator is None:
            key, value = line, ""
        else:
            key, value = line[:separator].strip(), line[separator + 1 :].strip()
        if not key or key in values:
            raise WorkflowError(f"invalid or duplicate property at {path}:{line_number}")
        values[key] = value
    return values


def expected_variant_count(properties: dict[str, str]) -> int:
    try:
        per_family = int(properties["safety_instances_per_family"])
        source_rules = int(properties["source_rules"])
    except (KeyError, ValueError) as exc:
        raise WorkflowError("configuration must define integer source_rules and safety_instances_per_family") from exc
    if per_family < 0 or source_rules < 1:
        raise WorkflowError("source_rules must be positive and safety_instances_per_family nonnegative")
    return 1 + len(SAFETY_FAMILIES) * per_family


def safe_run_directory(category: str, explicit: Path | None) -> Path:
    base = OUTPUTS[category].resolve()
    if explicit is None:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = base / f"{stamp}-{uuid.uuid4().hex[:8]}"
    else:
        target = explicit.expanduser().resolve()
    if target == base or base not in target.parents:
        raise WorkflowError(f"output must be a new child of {base}")
    for protected in RETAINED:
        protected = protected.resolve()
        if target == protected or protected in target.parents or target in protected.parents:
            raise WorkflowError(f"output overlaps retained evidence: {protected}")
    if target.exists():
        raise WorkflowError(f"output already exists; every run requires a fresh directory: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir()
    return target


def environment_record() -> dict[str, Any]:
    record: dict[str, Any] = {
        "python_executable": str(Path(sys.executable).resolve()),
        "python_sha256": digest(Path(sys.executable).resolve()) if Path(sys.executable).is_file() else None,
        "python_version": sys.version,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "logical_cpu_count": os.cpu_count(),
    }
    for module_name in ("z3", "defusedxml"):
        try:
            module = __import__(module_name)
            record[module_name] = getattr(module, "__version__", None) or (
                module.get_version_string() if module_name == "z3" else "installed"
            )
        except Exception as exc:  # recorded, then doctor reports the missing dependency
            record[module_name] = f"unavailable: {exc}"
    for executable in ("java", "javac"):
        found = shutil.which(executable)
        record[executable] = found
        if found:
            version = subprocess.run([found, "-version"], capture_output=True, text=True, check=False)
            record[f"{executable}_version"] = (version.stdout + version.stderr).strip().splitlines()[:2]
    return record


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def save_execution(run_dir: Path, record: dict[str, Any]) -> None:
    record["updated_at_utc"] = now()
    write_json(run_dir / "execution.json", record)


def copy_xacbench_snapshot(run_dir: Path) -> None:
    target = run_dir / "source-snapshot" / "tools" / "xacbench"
    target.mkdir(parents=True)
    for folder in ("src", "configs", "tests"):
        shutil.copytree(XACBENCH / folder, target / folder,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
    for name in ("build.sh", "README.md", "validate.py", "requirements-experiment.txt"):
        source = XACBENCH / name
        if source.is_file():
            shutil.copy2(source, target / name)
    framework = run_dir / "source-snapshot" / "draft_v2_graph_smt"
    shutil.copytree(ROOT / "src" / "abac_filter_verify", framework / "src" / "abac_filter_verify",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(ROOT / "run_experiments.py", framework / "run_experiments.py")
    guide = ROOT / "docs" / "experiment-workflows.md"
    if guide.is_file():
        shutil.copy2(guide, framework / "experiment-workflows.md")
    for name in ("pyproject.toml", "requirements-lock.txt"):
        if (ROOT / name).is_file():
            shutil.copy2(ROOT / name, framework / name)


def copy_framework_study_snapshot(run_dir: Path, slug: str, extra_inputs: list[Path] | None = None) -> None:
    entry = STUDIES[slug]
    module = entry["module"]
    snap = run_dir / "source-snapshot" / "draft_v2_graph_smt"
    (snap / "experiments").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "experiments" / f"{module}.py", snap / "experiments" / f"{module}.py")
    shutil.copytree(ROOT / "src" / "abac_filter_verify", snap / "src" / "abac_filter_verify",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(ROOT / "run_experiments.py", snap / "run_experiments.py")
    if slug == "corpus-scaling":
        shutil.copytree(XACBENCH, snap / "tools" / "xacbench",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "build"))
    guide = ROOT / "docs" / "experiment-workflows.md"
    if guide.is_file():
        shutil.copy2(guide, snap / "experiment-workflows.md")
    for name in ("pyproject.toml", "requirements-lock.txt"):
        if (ROOT / name).is_file():
            shutil.copy2(ROOT / name, snap / name)
    input_root = run_dir / "inputs"
    for source in extra_inputs or []:
        if source.is_file():
            if slug == "benchmarks":
                relative = Path("benchmark-data") / source.name
            else:
                try:
                    relative = source.resolve().relative_to(ROOT)
                except ValueError:
                    relative = Path("custom") / source.name
            destination = input_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)


def snapshot_input_path(run_dir: Path, source: Path) -> Path:
    try:
        relative = source.resolve().relative_to(ROOT)
    except ValueError:
        relative = Path("custom") / source.name
    return run_dir / "inputs" / relative


def capture_process(command: list[str], cwd: Path, log_path: Path, timeout: int | None = None,
                    env: dict[str, str] | None = None) -> tuple[int | None, bool, str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=timeout)
        output = f"$ {' '.join(map(str, command))}\n\nSTDOUT\n{result.stdout}\nSTDERR\n{result.stderr}"
        log_path.write_text(output, encoding="utf-8")
        return result.returncode, False, result.stdout + result.stderr
    except subprocess.TimeoutExpired as exc:
        output = f"$ {' '.join(map(str, command))}\n\nTIMEOUT after {timeout}s\nSTDOUT\n{exc.stdout or ''}\nSTDERR\n{exc.stderr or ''}"
        log_path.write_text(output, encoding="utf-8")
        return None, True, output


def classify_status(return_code: int | None, summary: dict[str, Any] | None, timed_out: bool = False) -> str:
    if timed_out:
        return "INCOMPLETE"
    if summary is None:
        return "INCOMPLETE" if return_code == 0 else "FAIL"
    status = str(summary.get("status", ""))
    if status == "PASS" and return_code == 0:
        return "PASS"
    if status == "INCOMPLETE":
        return "INCOMPLETE"
    return "FAIL"


def make_package(run_dir: Path) -> Path:
    manifest = tree_hashes(run_dir)
    write_json(run_dir / "file-manifest.json", manifest)
    archive = run_dir.with_suffix(".zip")
    if archive.exists():
        raise WorkflowError(f"package already exists: {archive}")
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(run_dir.rglob("*")):
            if item.is_file() and "__pycache__" not in item.parts and item.suffix not in {".pyc", ".pyo"}:
                zf.write(item, Path(run_dir.name) / item.relative_to(run_dir))
    write_json(archive.with_suffix(".zip.sha256.json"), {"file": archive.name, "sha256": digest(archive)})
    return archive


def make_portable_package(source: Path, category: str, output: Path | None) -> Path:
    target = safe_run_directory(category, output)
    payload = target / "payload"
    shutil.copytree(source, payload, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
    write_json(target / "packaging.json", {
        "source_run": str(source),
        "source_execution_sha256": digest(source / "execution.json"),
        "packaged_at_utc": now(),
        "file_count": len(tree_hashes(payload)),
    })
    archive = target / f"{source.name}.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(target.rglob("*")):
            if item.is_file() and item != archive and item.suffix not in {".pyc", ".pyo"}:
                zf.write(item, Path(target.name) / item.relative_to(target))
    write_json(archive.with_suffix(".zip.sha256.json"), {"file": archive.name, "sha256": digest(archive)})
    return archive


def corpus_report(run_dir: Path, config: dict[str, Any], rows: list[dict[str, Any]], timeout_ms: int, worker_wall_seconds: int, status: str) -> None:
    datasets = config.get("datasets", [])
    gen = config.get("config", {})
    lines = [
        "# xacBench corpus execution",
        "",
        f"Execution status: **{status}**",
        "",
        "This is a fresh synthetic run from the canonical framework entrypoint. It is not a historical measurement and does not reproduce the healthcare policy’s bag semantics or distribution.",
        "",
        "## Requested configuration",
        "",
        f"- Source rules per dataset: {gen.get('source_rules', 'unknown')}",
        f"- Seed: {gen.get('seed', 'unknown')}",
        f"- Duplicate copies / strict subsets / union-covered rules: {gen.get('duplicate_copies', 'unknown')} / {gen.get('subset_rules', 'unknown')} / {gen.get('union_rules', 'unknown')}",
        f"- Safety instances per family: {gen.get('safety_instances_per_family', 'unknown')}",
        f"- Expected generated variants: {len(datasets)} (derived from configuration)",
        f"- Query timeout: {timeout_ms} ms; worker wall limit: {worker_wall_seconds} s",
        "",
        "## Dataset results",
        "",
        "| Dataset | Status | Source / feasible | Independent redundant | Graph candidates | Graph removed / retained | Exact-all removed / retained | Safety |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        status_row = row.get("status", "INCOMPLETE")
        if status_row != "PASS":
            lines.append(f"| {row.get('dataset', '?')} | {status_row} | — | — | — | — | — | — |")
            continue
        lines.append(
            f"| {row['dataset']} | PASS | {row['source_rules']} / {row['feasible_source_rules']} | "
            f"{row['independently_redundant_rules']} | {row['graph_candidates']} | "
            f"{row['graph_removed']} / {row['graph_retained']} | "
            f"{row['exact_all_removed']} / {row['exact_all_retained']} | {row.get('final_safety', 'n/a')} |"
        )
    lines.extend([
        "",
        "The validation process retains the native importer, graph, SMT, and repair pipeline; bounded independent XML and finite evaluation; feasibility checks for every source rule; motif truth tables; exact-all comparison; and sequential deletion equivalence. Safety variants require an authorized bad trace before repair, full finite safety afterward, participant agreement, rewrite fidelity, and must-allow preservation.",
        "",
        "All validation output is stored under validation/ and is separate from generated input artifacts under inputs/. Per-run input hashes are checked after the workers finish.",
        "",
        "## Reproduction notes",
        "",
        "Execution metadata, logs, the exact configuration, source snapshot, and a portable ZIP with a SHA-256 sidecar are included with this run. Each run is a newly constructed result; it must not be presented as a historical paper measurement.",
    ])
    (run_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_xacbench(args: argparse.Namespace, validate: bool) -> int:
    preset = args.preset or ("custom" if args.config else "pilot")
    config_path = (args.config.expanduser().resolve() if args.config else XACBENCH / "configs" / f"{preset}.properties")
    if not config_path.is_file():
        raise WorkflowError(f"configuration file does not exist: {config_path}")
    properties = parse_properties(config_path)
    expected = expected_variant_count(properties)
    if shutil.which("java") is None or shutil.which("javac") is None:
        raise WorkflowError("Java 21 JDK is required; install it and retry")
    if validate and (shutil.which("python3") is None or "unavailable" in str(environment_record().get("z3", ""))):
        raise WorkflowError("the corpus workflow requires the experiment Python environment with z3-solver")

    timeout_ms = getattr(args, "timeout_ms", 5000)
    worker_wall_seconds = getattr(args, "worker_wall_seconds", 900)
    run_dir = safe_run_directory("xacbench", args.output)
    started = time.monotonic()
    record: dict[str, Any] = {
        "schema": "experiment-execution/1.0",
        "workflow": "xacbench-corpus" if validate else "xacbench-generate",
        "run_id": run_dir.name,
        "started_at_utc": now(),
        "command": sys.argv,
        "working_directory": os.getcwd(),
        "environment": environment_record(),
        "configuration": {"path": str(config_path), "sha256": digest(config_path), "values": properties},
        "source_hashes": {},
        "expected_variant_count": expected,
        "query_timeout_ms": timeout_ms,
        "worker_wall_seconds": worker_wall_seconds,
        "exit_status": None,
        "status": "RUNNING",
    }
    save_execution(run_dir, record)
    (run_dir / "logs").mkdir()
    copy_xacbench_snapshot(run_dir)
    config_copy = run_dir / "configs" / "custom.properties"
    config_copy.parent.mkdir(parents=True)
    shutil.copy2(config_path, config_copy)
    source_files = [ROOT / "run_experiments.py", XACBENCH / "src" / "PaperDatasetGenerator.java",
                    XACBENCH / "validate.py", XACBENCH / "build.sh", XACBENCH / "requirements-experiment.txt"]
    source_files.extend(sorted((XACBENCH / "tests").glob("*.py")))
    source_files.extend(sorted((ROOT / "src" / "abac_filter_verify").rglob("*.py")))
    record["source_hashes"] = {str(p.relative_to(ROOT)) if ROOT in p.parents else str(p): digest(p) for p in source_files}
    record["source_hashes"]["configuration_copy_sha256"] = digest(config_copy)
    save_execution(run_dir, record)

    build_rc, build_timeout, _ = capture_process(["sh", str(XACBENCH / "build.sh")], ROOT, run_dir / "logs" / "build.log", timeout=180)
    if build_rc != 0 or build_timeout:
        record.update({"status": "INCOMPLETE" if build_timeout else "FAIL", "exit_status": 1 if build_timeout else int(build_rc or 1)})
        record["finished_at_utc"] = now()
        record["duration_seconds"] = round(time.monotonic() - started, 3)
        save_execution(run_dir, record)
        make_package(run_dir)
        return int(record["exit_status"])

    input_root = run_dir / "inputs" / preset
    generate_command = ["java", "-jar", str(XACBENCH / "build" / "paper-profile.jar"), "--config", str(config_path), "--output", str(input_root)]
    gen_rc, gen_timeout, _ = capture_process(generate_command, ROOT, run_dir / "logs" / "generator.log", timeout=180)
    corpus_path = input_root / "corpus.json"
    rows: list[dict[str, Any]] = []
    status = "PASS"
    if gen_timeout or gen_rc != 0:
        status = "INCOMPLETE" if gen_timeout else "FAIL"
    elif not corpus_path.is_file():
        status = "FAIL"
    else:
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        write_json(run_dir / "requested-corpus.json", corpus)
        entries = corpus.get("datasets", [])
        if len(entries) != expected:
            status = "FAIL"
        if validate:
            baseline = tree_hashes(input_root)
            write_json(run_dir / "input-integrity-baseline.json", baseline)
            for entry in entries:
                dataset = input_root / entry["directory"]
                result_dir = run_dir / "validation" / entry["directory"]
                command = [sys.executable, str(XACBENCH / "validate.py"), "--dataset", str(dataset),
                           "--framework-root", str(ROOT), "--timeout-ms", str(timeout_ms), "--output", str(result_dir)]
                rc, timed_out, _ = capture_process(command, ROOT, run_dir / "logs" / "validation" / f"{entry['directory']}.log", timeout=worker_wall_seconds)
                result_file = result_dir / "summary.json"
                summary = json.loads(result_file.read_text(encoding="utf-8")) if result_file.is_file() else None
                row_status = classify_status(rc, summary, timed_out)
                if summary is None:
                    summary = {"dataset": entry["directory"], "status": row_status, "error": "worker returned no summary"}
                    write_json(result_file, summary)
                else:
                    summary["status"] = row_status
                    write_json(result_file, summary)
                rows.append(summary)
                if row_status != "PASS" and status == "PASS":
                    status = row_status
            after = tree_hashes(input_root)
            changed = sorted(set(baseline) | set(after))
            changed = [name for name in changed if baseline.get(name) != after.get(name)]
            integrity = {"all_inputs_unchanged": not changed, "changed_paths": changed,
                         "baseline_file_count": len(baseline), "after_file_count": len(after)}
            write_json(run_dir / "input-integrity-result.json", integrity)
            if changed:
                status = "FAIL"
        else:
            status = "PASS" if len(entries) == expected else "FAIL"

    exit_code = 0 if status == "PASS" else 2 if status == "INCOMPLETE" else 1
    write_json(run_dir / "summary.json", {"status": status, "expected_dataset_count": expected,
               "generated_dataset_count": len(rows) if validate else len(json.loads(corpus_path.read_text()).get("datasets", [])) if corpus_path.is_file() else 0,
               "datasets": rows})
    if validate and corpus_path.is_file():
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        corpus_report(run_dir, corpus, rows, timeout_ms, worker_wall_seconds, status)
    record.update({"status": status, "exit_status": exit_code, "finished_at_utc": now(),
                   "duration_seconds": round(time.monotonic() - started, 3)})
    save_execution(run_dir, record)
    archive = make_package(run_dir)
    print(f"Run directory: {run_dir}\nPackage: {archive}\nStatus: {status}")
    return exit_code


def study_artifact_source(slug: str) -> Path:
    name = STUDIES[slug]["artifact"]
    return ROOT.parent / "journal-paper" / "artifacts" / name


def copy_frozen_artifact(source: Path, target: Path, scale: bool) -> None:
    target.mkdir(parents=True)
    if not scale:
        shutil.copytree(source, target, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
        return
    freeze_path = source / "freeze.json"
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    shutil.copy2(freeze_path, target / "freeze.json")
    shutil.copy2(source / "driver.py", target / "driver.py")
    for entry in freeze.get("files", []):
        rel = Path(entry["path"])
        if rel.is_absolute() or ".." in rel.parts:
            raise WorkflowError(f"unsafe path in frozen manifest: {rel}")
        original = (source / rel).resolve()
        if source.resolve() not in original.parents or not original.is_file():
            raise WorkflowError(f"frozen artifact is missing or escapes its root: {rel}")
        destination = target / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(original, destination)
        if digest(destination) != entry["sha256"]:
            raise WorkflowError(f"frozen artifact hash mismatch after copying: {rel}")


def study_snapshot_inputs(slug: str, args: argparse.Namespace) -> list[Path]:
    inputs: list[Path] = []
    if slug == "accuracy":
        inputs.extend([
            args.xml.expanduser().resolve() if args.xml else ROOT / "data" / "typed" / "typed_accuracy.xml",
            args.schema.expanduser().resolve() if args.schema else ROOT / "data" / "typed" / "typed_accuracy.schema.json",
        ])
    elif slug == "benchmarks":
        data_dir = args.data_dir.expanduser().resolve() if args.data_dir else ROOT / "data" / "generated"
        for manifest in sorted(data_dir.glob("*.manifest.json")) if data_dir.is_dir() else []:
            stem = manifest.name[:-len(".manifest.json")]
            inputs.extend([manifest, data_dir / f"{stem}.xml", data_dir / f"{stem}.schema.json"])
    elif slug == "journal-confirmatory":
        inputs.append(ROOT / "docs" / "journal-confirmatory-config.json")
        inputs.extend(sorted((ROOT / "docs" / "protocols").glob("journal-confirmatory-*")))
    elif slug == "round2-validation":
        inputs.extend([ROOT / "docs" / "round2-study-config.json", ROOT / "docs" / "empirical-protocol.md"])
    elif slug == "round4-participant":
        inputs.extend([ROOT / "docs" / "round4-normalized-participant-config.json"])
        protocol = ROOT / "docs" / "protocols" / "round4-normalized-participant-f1014b5c3b4772b26b21203efbba6cb5b414ab5719ddb2e02e72fb12fc97ebdb.md"
        inputs.append(protocol)
    return inputs


def run_framework_study(slug: str, args: argparse.Namespace, run_dir: Path) -> tuple[int, str, dict[str, Any]]:
    module = STUDIES[slug]["module"]
    output = run_dir / "results"
    output.mkdir()
    extra: list[str] = []
    if slug == "corpus-scaling":
        extra = ["--output", str(output), "--sizes", args.sizes or "100,1000",
                 "--seeds", args.seeds, "--repeats", str(args.repeats if args.repeats is not None else 3),
                 "--warmups", str(args.warmups if args.warmups is not None else 1),
                 "--budget-hours", str(args.budget_hours), "--timeout-ms", str(args.timeout_ms),
                 "--worker-wall-seconds", str(args.worker_wall_seconds),
                 "--audit-wall-seconds", str(args.audit_wall_seconds)]
        manuscript = (args.protected_manuscript.expanduser().resolve()
                      if args.protected_manuscript else ROOT.parent / "journal-paper" / "main.tex")
        if args.protected_manuscript and not manuscript.is_file():
            raise WorkflowError(f"protected manuscript does not exist: {manuscript}")
        if manuscript.is_file():
            extra.extend(["--protected-manuscript", str(manuscript)])
    elif slug == "accuracy":
        xml_source = args.xml.expanduser().resolve() if args.xml else ROOT / "data" / "typed" / "typed_accuracy.xml"
        schema_source = args.schema.expanduser().resolve() if args.schema else ROOT / "data" / "typed" / "typed_accuracy.schema.json"
        xml = snapshot_input_path(run_dir, xml_source)
        schema = snapshot_input_path(run_dir, schema_source)
        extra = ["--xml", str(xml), "--schema", str(schema), "--output", str(output / "accuracy.csv")]
    elif slug == "scaling":
        extra = ["--output", str(output / "generated")]
        if args.sizes:
            extra.extend(["--sizes", args.sizes])
        if args.rhos:
            extra.extend(["--rhos", args.rhos])
    elif slug == "benchmarks":
        data_dir = run_dir / "inputs" / "benchmark-data"
        flat = sorted(data_dir.glob("*.manifest.json")) if data_dir.is_dir() else []
        if not flat or any(not (data_dir / f"{p.name[:-len('.manifest.json')]}.xml").is_file() or
                           not (data_dir / f"{p.name[:-len('.manifest.json')]}.schema.json").is_file() for p in flat):
            raise WorkflowError(f"historical benchmark needs flat *.manifest.json, *.xml, and *.schema.json inputs: {data_dir}")
        extra = ["--data", str(data_dir), "--raw", str(output / "scaling_raw.csv"),
                 "--summary", str(output / "scaling_summary.csv"), "--metadata", str(output / "metadata.json")]
        if args.repeats is not None:
            extra.extend(["--repeats", str(args.repeats)])
        if args.warmups is not None:
            extra.extend(["--warmups", str(args.warmups)])
    elif slug == "journal-validation":
        extra = ["--output", str(output / "journal_validation_raw.csv"),
                 "--metadata", str(output / "journal_validation_metadata.json")]
        if args.sizes:
            extra.extend(["--sizes", args.sizes])
    elif slug == "journal-confirmatory":
        extra = ["--raw", str(output / "journal_confirmatory_raw.csv"),
                 "--summary", str(output / "journal_confirmatory_summary.csv"),
                 "--metadata", str(output / "journal_confirmatory_metadata.json"),
                 "--report", str(output / "journal_confirmatory_report.md")]
        if args.sizes:
            extra.extend(["--sizes", args.sizes])
    elif slug == "round2-validation":
        if not Path("/proc/cpuinfo").is_file():
            return 2, "UNSUPPORTED", {"reason": "the frozen driver reads /proc/cpuinfo unconditionally; no portable derivative was created", "source_driver_sha256": digest(ROOT / "experiments" / f"{module}.py")}
        extra = ["--raw", str(output / "round2_validation_raw.csv"),
                 "--metadata", str(output / "round2_validation_metadata.json"),
                 "--controls", str(output / "round2_control_ledger.csv"),
                 "--report", str(output / "round2_validation_report.md")]
    elif slug == "round4-participant":
        extra = ["--config", str(ROOT / "docs" / "round4-normalized-participant-config.json"),
                 "--runs", str(output / "round4_normalized_participant_runs.csv"),
                 "--queries", str(output / "round4_normalized_participant_queries.csv"),
                 "--summary", str(output / "round4_normalized_participant_summary.csv"),
                 "--metadata", str(output / "round4_normalized_participant_metadata.json"),
                 "--report", str(output / "round4_normalized_participant_report.md")]
    command = [sys.executable, "-m", f"experiments.{module}", *extra]
    env = os.environ.copy()
    working_root = run_dir / "source-snapshot" / "draft_v2_graph_smt" if slug == "corpus-scaling" else ROOT
    if slug == "corpus-scaling":
        command = [sys.executable, str(working_root / "experiments" / f"{module}.py"), *extra]
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(working_root / "src"), str(working_root), env.get("PYTHONPATH", "")]))
    wall_limit = args.budget_hours * 3600 + 180 if slug == "corpus-scaling" else args.study_wall_seconds
    rc, timed_out, tail = capture_process(command, working_root, run_dir / "logs" / "study.log", timeout=wall_limit, env=env)
    detail = {"return_code": rc, "timed_out": timed_out, "command": command, "output_tail": tail[-4000:]}
    if slug == "corpus-scaling" and (output / "summary.json").is_file():
        detail["corpus_scaling"] = json.loads((output / "summary.json").read_text())
    return (2 if timed_out or rc is None else int(rc)), ("INCOMPLETE" if timed_out or (slug == "corpus-scaling" and rc == 2) else "PASS" if rc == 0 else "FAIL"), detail


def run_artifact_study(slug: str, run_dir: Path, args: argparse.Namespace) -> tuple[int, str, dict[str, Any]]:
    source = study_artifact_source(slug)
    isolated = run_dir / "artifact-copy"
    is_scale = slug == "scale-sessions"
    copy_frozen_artifact(source, isolated, is_scale)
    driver = isolated / "driver.py"
    command = [sys.executable, str(driver)]
    rc, timed_out, tail = capture_process(command, isolated, run_dir / "logs" / "study.log", timeout=args.study_wall_seconds)
    if timed_out:
        return 2, "INCOMPLETE", {"return_code": None, "timed_out": True, "command": command, "output_tail": tail[-4000:]}
    status = "PASS" if rc == 0 else "FAIL"
    return int(rc or 0), status, {"return_code": rc, "timed_out": False, "command": command, "output_tail": tail[-4000:]}


def run_study(args: argparse.Namespace) -> int:
    slug = args.name
    if slug not in STUDIES:
        raise WorkflowError(f"unknown study: {slug}")
    run_dir = safe_run_directory("paper-studies", args.output)
    started = time.monotonic()
    record = {"schema": "experiment-execution/1.0", "workflow": slug, "run_id": run_dir.name,
              "started_at_utc": now(), "command": sys.argv, "working_directory": os.getcwd(),
              "environment": environment_record(), "source_hashes": {}, "status": "RUNNING", "exit_status": None,
              "workflow_options": {key: value for key, value in vars(args).items() if key != "output"}}
    save_execution(run_dir, record)
    (run_dir / "logs").mkdir()
    if slug in ("composition", "scale-sessions"):
        source = study_artifact_source(slug)
        record["source_hashes"] = {"run_experiments.py": digest(ROOT / "run_experiments.py"),
                                   **{f"artifact/{name}": value for name, value in tree_hashes(source).items()}}
        snapshot = run_dir / "source-snapshot" / "draft_v2_graph_smt"
        snapshot.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "run_experiments.py", snapshot / "run_experiments.py")
        guide = ROOT / "docs" / "experiment-workflows.md"
        if guide.is_file():
            shutil.copy2(guide, snapshot / "experiment-workflows.md")
        try:
            rc, status, detail = run_artifact_study(slug, run_dir, args)
        except Exception as exc:
            rc, status, detail = 1, "FAIL", {"error": str(exc)}
    else:
        module = STUDIES[slug]["module"]
        source_files = [ROOT / "run_experiments.py", ROOT / "experiments" / f"{module}.py"]
        source_files.extend(sorted((ROOT / "src" / "abac_filter_verify").rglob("*.py")))
        if slug == "corpus-scaling":
            source_files.extend([XACBENCH / "src" / "PaperDatasetGenerator.java", XACBENCH / "validate.py",
                                 XACBENCH / "build.sh", XACBENCH / "requirements-experiment.txt"])
        extra_inputs = study_snapshot_inputs(slug, args)
        record["source_hashes"] = {str(p.relative_to(ROOT)): digest(p) for p in source_files}
        record["input_hashes"] = {str(p): digest(p) for p in extra_inputs if p.is_file()}
        record["workflow_options"] = {key: value for key, value in vars(args).items() if key != "output"}
        try:
            copy_framework_study_snapshot(run_dir, slug, extra_inputs)
            rc, status, detail = run_framework_study(slug, args, run_dir)
        except Exception as exc:
            rc, status, detail = 1, "FAIL", {"error": str(exc)}
    record["study_result"] = detail
    record.update({"status": status, "exit_status": rc, "finished_at_utc": now(),
                   "duration_seconds": round(time.monotonic() - started, 3)})
    save_execution(run_dir, record)
    write_json(run_dir / "summary.json", {"study": slug, "status": status, "exit_status": rc, **detail})
    if status == "UNSUPPORTED":
        (run_dir / "report.md").write_text(
            "# Study execution status\n\nUNSUPPORTED\n\n"
            + str(detail.get("reason", "Host prerequisites are unavailable.")) + "\n",
            encoding="utf-8",
        )
    archive = make_package(run_dir)
    print(f"Run directory: {run_dir}\nPackage: {archive}\nStatus: {status}")
    return rc


def doctor() -> int:
    env = environment_record()
    benchmark_inputs = sorted((ROOT / "data" / "generated").glob("*.manifest.json")) if (ROOT / "data" / "generated").is_dir() else []
    checks = {
        "java": env.get("java"), "javac": env.get("javac"), "python": env.get("python_executable"),
        "z3": env.get("z3"), "defusedxml": env.get("defusedxml"),
        "round2_cpuinfo": str(Path("/proc/cpuinfo").is_file()),
        "historical_flat_benchmark_manifests": len(benchmark_inputs),
        "xacbench_source": str((XACBENCH / "src" / "PaperDatasetGenerator.java").is_file()),
    }
    print(json.dumps({"environment": env, "checks": checks, "study_costs": {name: info["cost"] for name, info in STUDIES.items()}}, indent=2))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate xacBench corpora and run retained paper studies.")
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="list supported workflows")
    commands.add_parser("doctor", help="check experiment prerequisites")
    for command in ("generate", "corpus"):
        sub = commands.add_parser(command)
        choices = ("pilot", "followup")
        sub.add_argument("--preset", choices=choices, default=None if command == "corpus" else "pilot")
        sub.add_argument("--config", type=Path, help="custom Java properties file; overrides preset selection")
        sub.add_argument("--output", type=Path, help="new directory beneath output/xacbench")
        if command == "corpus":
            sub.add_argument("--timeout-ms", type=int, default=5000)
            sub.add_argument("--worker-wall-seconds", type=int, default=900)
    study = commands.add_parser("study", help="run one retained experiment in output/paper-studies")
    study.add_argument("name", choices=tuple(STUDIES))
    study.add_argument("--output", type=Path, help="new directory beneath output/paper-studies")
    study.add_argument("--sizes")
    study.add_argument("--rhos")
    study.add_argument("--xml", type=Path)
    study.add_argument("--schema", type=Path)
    study.add_argument("--data-dir", type=Path)
    study.add_argument("--repeats", type=int)
    study.add_argument("--warmups", type=int)
    study.add_argument("--study-wall-seconds", type=int, default=3600)
    study.add_argument("--seeds", default="20261117,20261118,20261119")
    study.add_argument("--budget-hours", type=float, default=24)
    study.add_argument("--timeout-ms", type=int, default=5000)
    study.add_argument("--worker-wall-seconds", type=int, default=3600)
    study.add_argument("--audit-wall-seconds", type=int, default=7200)
    study.add_argument("--protected-manuscript", type=Path,
                       help="optional file whose bytes are checked during corpus-scaling runs")
    package = commands.add_parser("package", help="create a portable ZIP from an existing run directory")
    package.add_argument("run_directory", type=Path)
    package.add_argument("--output", type=Path, help="new directory in the matching output category")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "list":
        print("Corpus workflows: generate, corpus (preset pilot/followup or --config custom.properties)")
        print("Each run creates a new timestamped directory in output/xacbench, including execution metadata, logs, source snapshot, report, hashes, and ZIP.")
        print("Paper studies:")
        for name, item in STUDIES.items():
            print(f"  {name:24} [{item['cost']:6}] {item['description']}")
        return 0
    if args.command == "doctor":
        return doctor()
    if args.command == "generate":
        if args.config and args.preset:
            # A preset default is not user intent; custom config wins when supplied.
            args.preset = None
        return run_xacbench(args, validate=False)
    if args.command == "corpus":
        if args.timeout_ms <= 0 or args.worker_wall_seconds <= 0:
            raise WorkflowError("query and worker timeouts must be positive")
        if args.config and args.preset:
            args.preset = None
        if not args.preset and not args.config:
            args.preset = "pilot"
        return run_xacbench(args, validate=True)
    if args.command == "study":
        return run_study(args)
    if args.command == "package":
        source = args.run_directory.expanduser().resolve()
        if not source.is_dir() or source.parent not in [p.resolve() for p in OUTPUTS.values()]:
            raise WorkflowError("package source must be a completed run directory under output/xacbench or output/paper-studies")
        if not (source / "execution.json").is_file():
            raise WorkflowError("package source is missing execution.json")
        category = "xacbench" if source.parent == OUTPUTS["xacbench"].resolve() else "paper-studies"
        archive = make_portable_package(source, category, args.output)
        print(archive)
        return 0
    raise WorkflowError(f"unsupported command: {args.command}")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except WorkflowError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
