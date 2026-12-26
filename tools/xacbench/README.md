# Canonical xacBench paper profile

This folder is the maintained implementation of the xacBench finite-fragment generator and validator. Use the shared entrypoint at the parent framework root:

    python run_experiments.py list
    python run_experiments.py generate --preset pilot
    python run_experiments.py corpus --preset pilot

The Java generator source, preset configurations, and seven original generator tests live here. The validator keeps all independent XML/finite, native importer/graph/SMT, sequential deletion, safety-repair, and must-allow checks. Runs store generated inputs separately from validation output and capture a fresh per-run input integrity baseline.

See docs/experiment-workflows.md for custom configuration, budgets, paper-study commands, output and packaging details, limitations, and environment reproduction instructions.
