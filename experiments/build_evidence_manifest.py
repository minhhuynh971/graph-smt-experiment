#!/usr/bin/env python3
"""Bind the complete tracked journal evidence closure to SHA-256 hashes."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path


ROOTS = (
    Path("docs"), Path("schemas"), Path("src/abac_filter_verify"),
    Path("tests"), Path("experiments"), Path("independent_oracle"),
    Path("data"), Path("results"),
    Path("../journal-paper/revision"),
)
TOP_LEVEL = (
    Path("README.md"), Path("pyproject.toml"), Path("requirements-lock.txt"),
    Path("reproduce_journal.sh"),
    Path("../journal-paper/main.tex"), Path("../journal-paper/references.bib"),
    Path("../journal-paper/PACKAGE_STATUS.md"), Path("../journal-paper/README.md"),
)
EXCLUDED_NAMES = {"evidence-manifest.json"}
EXCLUDED_PARTS = {"__pycache__", ".pytest_cache", ".venv", "build"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def included(path: Path) -> bool:
    return path.is_file() and path.name not in EXCLUDED_NAMES and not (set(path.parts) & EXCLUDED_PARTS)


def closure() -> list[Path]:
    paths = set(TOP_LEVEL)
    for root in ROOTS:
        if root.is_dir():
            paths.update(path for path in root.rglob("*") if included(path))
    return sorted((path for path in paths if included(path)), key=lambda item: str(item))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("results/evidence-manifest.json"))
    args = parser.parse_args(argv)
    files = [
        {"path": str(path), "bytes": path.stat().st_size, "sha256": sha256(path)}
        for path in closure()
    ]
    missing = sorted(str(path) for path in TOP_LEVEL if not path.is_file())
    manifest = {
        "schema": "journal-evidence-manifest/2.0",
        "generated_utc": dt.datetime.now(dt.UTC).isoformat(),
        "hash_algorithm": "sha256",
        "closure_policy": {
            "roots": [str(path) for path in ROOTS],
            "top_level": [str(path) for path in TOP_LEVEL],
            "excluded_parts": sorted(EXCLUDED_PARTS),
            "self_excluded": str(args.output),
        },
        "files": files,
        "missing": missing,
        "complete": not missing,
    }
    args.output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "files": len(files), "missing": missing}))
    return 0 if not missing else 1


if __name__ == "__main__":
    raise SystemExit(main())
