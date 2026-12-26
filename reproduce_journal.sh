#!/usr/bin/env bash
set -euo pipefail

PYTHON_BIN="${PYTHON_BIN:-.venv/bin/python}"

"$PYTHON_BIN" -m pytest -q
"$PYTHON_BIN" experiments/run_journal_validation.py
"$PYTHON_BIN" experiments/run_journal_confirmatory.py
"$PYTHON_BIN" experiments/run_round4_normalized_participant.py
"$PYTHON_BIN" experiments/run_round2_validation.py
"$PYTHON_BIN" experiments/build_semantic_taxonomy.py
"$PYTHON_BIN" experiments/run_literature_audit.py
"$PYTHON_BIN" experiments/render_journal_tables.py
"$PYTHON_BIN" experiments/build_evidence_manifest.py

echo "Journal evidence reproduction completed."
