#!/usr/bin/env python3
"""Reproducible metadata search for the journal originality audit.

The script records verbatim Crossref and OpenAlex responses and a deduplicated
screening sheet.  Metadata search supports discovery; feature judgments remain
source-level author decisions in ``docs/originality-audit.md``.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import re
import urllib.parse
import urllib.request
from pathlib import Path


QUERIES = (
    "attribute based access control policy repair SMT graph",
    "XACML policy redundancy change impact SMT",
    "access control runtime monitor policy repair",
    "ABAC graph analysis incremental verification",
    "quantitative access control policy repair permissiveness",
)

KEYWORDS = (
    "access control", "abac", "xacml", "authorization", "policy repair",
    "policy analysis", "usage control", "runtime monitor",
)


def fetch_json(url: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "abac-journal-literature-audit/1.0 (mailto:artifact@example.invalid)"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def normalized_title(value: str) -> str:
    return " ".join(value.lower().split())


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fallback_bibliography(path: Path, records: dict) -> int:
    text = path.read_text(encoding="utf-8")
    count = 0
    for block in re.findall(r"@[A-Za-z]+\{[^@]+?(?=\n@|\Z)", text, flags=re.DOTALL):
        title_match = re.search(r"\btitle\s*=\s*\{(.+?)\}\s*,", block, flags=re.DOTALL)
        if not title_match:
            continue
        title = re.sub(r"[{}]", "", title_match.group(1)).replace("\n", " ")
        title = " ".join(title.split())
        doi_match = re.search(r"\bdoi\s*=\s*\{(.+?)\}", block, flags=re.DOTALL)
        year_match = re.search(r"\byear\s*=\s*\{(\d{4})\}", block)
        doi = doi_match.group(1).strip().lower() if doi_match else ""
        key = doi or normalized_title(title)
        haystack = normalized_title(title)
        records.setdefault(key, {
            "title": title,
            "doi": doi,
            "year": int(year_match.group(1)) if year_match else None,
            "venue": "",
            "url": "",
            "sources": {"committed-bibliography"},
            "queries": {"author-curated corpus"},
            "auto_relevant": any(keyword in haystack for keyword in KEYWORDS),
        })
        count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=Path("results/literature-audit"))
    parser.add_argument("--rows", type=int, default=20)
    parser.add_argument("--fallback-bib", type=Path, default=Path("../journal-paper/references.bib"))
    args = parser.parse_args(argv)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    records = {}
    searches = []
    failures = []
    for source, template in (
        ("crossref", "https://api.crossref.org/works?query.bibliographic={query}&filter=from-pub-date:2000-01-01,until-pub-date:2026-12-31&rows={rows}"),
        ("openalex", "https://api.openalex.org/works?search={query}&filter=from_publication_date:2000-01-01,to_publication_date:2026-12-31&per-page={rows}"),
    ):
        for index, query in enumerate(QUERIES, start=1):
            url = template.format(query=urllib.parse.quote(query), rows=args.rows)
            try:
                payload = fetch_json(url)
            except Exception as error:  # Preserve an auditable failed source rather than invent results.
                failures.append({"source": source, "query": query, "url": url, "error": str(error)})
                continue
            raw_path = args.output_dir / f"{source}-{index}.json"
            raw_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            searches.append({
                "source": source,
                "query": query,
                "url": url,
                "raw_file": raw_path.name,
                "raw_sha256": sha256(raw_path),
            })
            items = payload["message"]["items"] if source == "crossref" else payload["results"]
            for item in items:
                if source == "crossref":
                    title = (item.get("title") or [""])[0]
                    doi = item.get("DOI", "").lower()
                    year_parts = (item.get("published-print") or item.get("published-online") or {}).get("date-parts", [[None]])
                    year = year_parts[0][0]
                    venue = (item.get("container-title") or [""])[0]
                    abstract = item.get("abstract", "")
                    item_url = item.get("URL", "")
                else:
                    title = item.get("title") or ""
                    doi_url = item.get("doi") or ""
                    doi = doi_url.removeprefix("https://doi.org/").lower()
                    year = item.get("publication_year")
                    venue = ((item.get("primary_location") or {}).get("source") or {}).get("display_name", "")
                    abstract = ""
                    item_url = item.get("id", "")
                key = doi or normalized_title(title)
                if not key:
                    continue
                haystack = normalized_title(f"{title} {abstract}")
                auto_relevant = any(keyword in haystack for keyword in KEYWORDS)
                existing = records.setdefault(key, {
                    "title": title,
                    "doi": doi,
                    "year": year,
                    "venue": venue,
                    "url": item_url,
                    "sources": set(),
                    "queries": set(),
                    "auto_relevant": False,
                })
                existing["sources"].add(source)
                existing["queries"].add(query)
                existing["auto_relevant"] = existing["auto_relevant"] or auto_relevant

    fallback_count = fallback_bibliography(args.fallback_bib, records) if args.fallback_bib.exists() else 0
    sheet_path = args.output_dir / "screening.csv"
    fields = ("title", "doi", "year", "venue", "url", "sources", "queries", "auto_relevant", "manual_disposition", "reason")
    with sheet_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for record in sorted(records.values(), key=lambda item: (not item["auto_relevant"], -(item["year"] or 0), item["title"])):
            writer.writerow({
                **record,
                "sources": ";".join(sorted(record["sources"])),
                "queries": ";".join(sorted(record["queries"])),
                "auto_relevant": str(record["auto_relevant"]).lower(),
                "manual_disposition": "pending",
                "reason": "",
            })
    manifest = {
        "schema": "literature-audit-manifest/1.0",
        "executed_utc": dt.datetime.now(dt.UTC).isoformat(),
        "coverage": "Crossref and OpenAlex metadata; English bibliographic queries; 2000-2026",
        "inclusion_rule": "Title or metadata indicates access-control policy analysis, verification, monitoring, refinement, repair, or closely related authorization work.",
        "exclusion_rule": "Unrelated domain use of policy/graph/repair; no access-control method; duplicate record.",
        "searches": searches,
        "failed_searches": failures,
        "fallback_bibliography": str(args.fallback_bib),
        "fallback_bibliography_sha256": sha256(args.fallback_bib) if args.fallback_bib.exists() else None,
        "fallback_records_read": fallback_count,
        "deduplicated_records": len(records),
        "auto_relevant_records": sum(record["auto_relevant"] for record in records.values()),
        "screening_file": sheet_path.name,
        "screening_sha256": sha256(sheet_path),
        "limitation": "Metadata search cannot establish exhaustive absence or feature support; failed APIs remain visible and retained systems require source-level verification.",
    }
    manifest_path = args.output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"manifest": str(manifest_path), "records": len(records), "auto_relevant": manifest["auto_relevant_records"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
