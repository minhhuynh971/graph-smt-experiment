#!/usr/bin/env python3
"""Generate deterministic equality-policy benchmarks with explicit duplicate groups."""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path


NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
PO_POLICY = "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides"
PO_SET = "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:permit-overrides"
EQ = "urn:oasis:names:tc:xacml:1.0:function:string-equal"
STR = "http://www.w3.org/2001/XMLSchema#string"
ROLES = tuple(f"role{i}" for i in range(50))
DEPARTMENTS = tuple(f"dept{i}" for i in range(50))
ACTIONS = ("read", "write", "create", "delete")
CATEGORIES = {
    "role": "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject",
    "department": "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject",
    "action": "urn:oasis:names:tc:xacml:3.0:attribute-category:action",
}


@dataclass(frozen=True)
class GeneratedDataset:
    dataset_id: str
    xml: str
    schema: dict
    manifest: dict


def signature(index: int) -> tuple[str, str, str]:
    action = ACTIONS[index % len(ACTIONS)]
    role = ROLES[(index // len(ACTIONS)) % len(ROLES)]
    department = DEPARTMENTS[(index // (len(ACTIONS) * len(ROLES))) % len(DEPARTMENTS)]
    return role, department, action


def match(attribute: str, value: str) -> str:
    return (
        f'<Match MatchId="{EQ}"><AttributeValue DataType="{STR}">{value}</AttributeValue>'
        f'<AttributeDesignator AttributeId="{attribute}" Category="{CATEGORIES[attribute]}" DataType="{STR}" '
        f'MustBePresent="false"/></Match>'
    )


def unit(index: int, values: tuple[str, str, str]) -> str:
    role, department, action = values
    return (
        f'<Rule RuleId="r{index}" Effect="Permit"><Target><AnyOf><AllOf>'
        f'{match("role", role)}{match("department", department)}{match("action", action)}'
        f'</AllOf></AnyOf></Target></Rule>'
    )


def generate(n: int, rho: float, *, seed: int = 20260812) -> GeneratedDataset:
    del seed  # Reserved for future randomized mixtures; generation is currently deterministic.
    if n < 2 or not 0 <= rho < 1:
        raise ValueError("require n >= 2 and 0 <= rho < 1")
    duplicate_count = int(n * rho)
    unique_count = n - duplicate_count
    if unique_count > len(ROLES) * len(DEPARTMENTS) * len(ACTIONS):
        raise ValueError("requested unique prefix exceeds signature capacity")

    signatures = [signature(index) for index in range(unique_count)]
    duplicate_of: dict[int, int] = {}
    for offset in range(duplicate_count):
        anchor = offset % unique_count
        duplicate_of[unique_count + offset] = anchor
        signatures.append(signatures[anchor])

    groups: dict[tuple[str, str, str], list[int]] = {}
    for index, values in enumerate(signatures):
        groups.setdefault(values, []).append(index)
    duplicate_groups = [members for members in groups.values() if len(members) > 1]
    independent = sorted(member for group in duplicate_groups for member in group)
    canonical_remove = sorted(member for group in duplicate_groups for member in group[1:])

    dataset_id = f"scaling-n{n}-rho{int(rho * 100)}"
    body = "".join(unit(index, values) for index, values in enumerate(signatures))
    xml = (
        f'<?xml version="1.0"?><PolicySet xmlns="{NS}" PolicySetId="{dataset_id}" '
        f'PolicyCombiningAlgId="{PO_SET}"><Target/><Policy PolicyId="rules" '
        f'RuleCombiningAlgId="{PO_POLICY}"><Target/>{body}</Policy></PolicySet>'
    )
    schema = {
        "action_id": "action",
        "attributes": [
            {"id": "role", "side": "user", "kind": "categorical", "domain": list(ROLES)},
            {"id": "department", "side": "user", "kind": "categorical", "domain": list(DEPARTMENTS)},
            {"id": "action", "side": "action", "kind": "categorical", "domain": list(ACTIONS)},
        ],
    }
    policy_hash = hashlib.sha256(xml.encode()).hexdigest()
    manifest = {
        "dataset_id": dataset_id,
        "generator_version": "2",
        "N": n,
        "rho_requested": rho,
        "unique_count": unique_count,
        "planted_duplicate_count": duplicate_count,
        "duplicate_groups": duplicate_groups,
        "independent_redundant_indices": independent,
        "canonical_removal_indices": canonical_remove,
        "duplicate_of": duplicate_of,
        "policy_sha256": policy_hash,
    }
    return GeneratedDataset(dataset_id, xml, schema, manifest)


def write_dataset(dataset: GeneratedDataset, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{dataset.dataset_id}.xml").write_text(dataset.xml, encoding="utf-8")
    (directory / f"{dataset.dataset_id}.schema.json").write_text(
        json.dumps(dataset.schema, indent=2, sort_keys=True), encoding="utf-8"
    )
    (directory / f"{dataset.dataset_id}.manifest.json").write_text(
        json.dumps(dataset.manifest, indent=2, sort_keys=True), encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", default="25,50,100")
    parser.add_argument("--rhos", default="0.05,0.25,0.50,0.90")
    parser.add_argument("--output", default="data/generated")
    args = parser.parse_args()
    output = Path(args.output)
    count = 0
    for n in (int(value) for value in args.sizes.split(",")):
        for rho in (float(value) for value in args.rhos.split(",")):
            write_dataset(generate(n, rho), output)
            count += 1
    print(f"wrote {count} datasets to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
