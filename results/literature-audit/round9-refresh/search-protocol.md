# Round 9 Scholarly Literature Refresh

- Search date: 2026-11-04 (UTC date).
- Purpose: targeted novelty and close-comparator refresh for the journal manuscript; this is not a systematic review and does not assess a venue.
- Sources: Crossref works API and OpenAlex works API.
- Date window: 2000-01-01 through 2026-11-04 inclusive.
- Retrieval: top 20 records returned by each API for each query; complete URLs, response codes, totals, and returned metadata are retained in results.jsonl.
- Screening rule: use returned records to identify access-control policy analysis, verification, monitoring, refinement, repair, or closely related authorization work; verify close candidates against primary sources before changing manuscript claims.
- Limitation: relevance ranking is API-provided; metadata results cannot establish feature support, priority, or exhaustive absence. Abstract/full-text inspection is required for any comparator used in a claim.

## Queries

1. attribute based access control policy repair SMT graph
2. XACML policy redundancy change impact SMT
3. access control runtime monitor policy repair
4. ABAC graph analysis incremental verification
5. quantitative access control policy repair permissiveness

## Retrieval summary

| Query | API | HTTP | Total hits (reported) | Records captured | Error |
|---|---|---:|---:|---:|---|
| Q1 | crossref | 200 | 10004980 | 20 | — |
| Q1 | openalex | 200 | 459 | 20 | — |
| Q2 | crossref | 200 | 3537514 | 20 | — |
| Q2 | openalex | 200 | 38 | 20 | — |
| Q3 | crossref | 200 | 4066434 | 20 | — |
| Q3 | openalex | 200 | 7540 | 20 | — |
| Q4 | crossref | 200 | 5861626 | 20 | — |
| Q4 | openalex | 200 | 423 | 20 | — |
| Q5 | crossref | 200 | 4311762 | 20 | — |
| Q5 | openalex | 200 | 3401 | 20 | — |
