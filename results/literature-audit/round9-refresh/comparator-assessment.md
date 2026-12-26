# Round 9 Comparator Assessment

**Status:** GraSF has preliminary metadata/abstract screening only. Four locally available, cited full texts have now received a bounded source-level comparison; page locators and cell rationales are in local-comparator-notes.md. GraSF remains unscored and no feature-level claim is based on its abstract.

## High-relevance candidate: GraSF

- **Title:** “GraSF: Graph-based Similarity Filtering as a Preprocessing Step for SMT-based Verification of Cloud Access Policy Configuration”
- **Authors:** Tomohiro Takedato and Toshiharu Kato
- **Venue/date/pages:** 2026 IEEE International Conference on Software Testing, Verification and Validation Workshops (ICSTW), 18–22 May 2026, pp. 85–91
- **DOI:** 10.1109/ICSTW72326.2026.00030
- **Metadata records:** Crossref DOI record and OpenAlex work record are retained in results.jsonl.
- **Primary source:** https://ieeexplore.ieee.org/document/11600449

The OpenAlex-indexed abstract describes a graph-similarity preprocessing step for cloud IAM policy configuration, followed by comparison with Zelkova SMT verification. It reports five graph-analysis methods, features computed for 1,000 AWS IAM policies, and a logistic-regression model predicting subsumption relationships with reported accuracy/F1. This makes GraSF a close high-level comparator for graph-based filtering before SMT analysis.

The current journal manuscript describes a different contract: sound structural rejection of deletion candidates and impossible guard participants, followed by exact SMT confirmation for every accepted deletion and remaining participant, plus intentional safety repair under finite-state monitor constraints. The available abstract does not establish whether GraSF's predictor has a soundness or false-negative guarantee. Therefore this is a meaningful overlap signal, not yet a verified feature-by-feature distinction or an originality verdict.

The IEEE landing page returned an HTTP 202 CloudFront challenge with an empty body in this session; its Crossref-listed PDF link returned an HTTP 418 block page. The full paper was not inspected. Before adding GraSF to the manuscript or closing W2, obtain the published text through an accessible institutional/author copy and verify its formal guarantees, inputs, output use, and evaluation. Do not claim a novelty gap based on metadata or an abstract alone.

## Other records requiring disposition

| Record | Preliminary relevance | What remains unknown |
|---|---|---|
| “Modeling, Enforcement, and Analysis of ABAC Policies Using a Graph-based Framework,” DOI 10.2139/ssrn.6804399 | Potentially adjacent graph-based ABAC analysis | Search result supplied title/year only; no abstract or primary-text comparison completed. |
| “Checking Information Flow in Cloud-based IoT Access Control Policies,” DOI 10.34727/2026/isbn.978-3-85448-093-8_34 | Adjacent graph/SMT access-control analysis | Abstract centers on inter-device information flow, not policy repair; inspect full text only if the feature ledger shows overlap. |

## Screening boundary

The API search was targeted and capped at the top 20 returned records per source/query. It does not support an exhaustive novelty claim. GraSF is the main newly surfaced close candidate; the current scholarly contribution statement should remain bounded until its primary text is checked.
