# Package validation record

## Packaging checks

- Staged 445 source, documentation, data, test, and frozen-artifact files (about 9.1 MB uncompressed). Interpreter caches, generated smoke outputs, manuscript files, and PDFs are excluded.
- Copied the composition and scale-session artifacts from their freeze manifests and verified every included artifact file against its recorded SHA-256.
- Included all 18 original per-dataset configurations, source/input hashes, the Nov. 24 run ledger and raw observations, implementation diff, stop receipt, and selected validation receipts.
- The package-only unified diff covers the framework wrapper, scaling driver, report consolidator, and workflow instructions. The canonical framework files were not edited. The canonical manuscript was not copied or edited; its current SHA-256 is 3d99902edb492ffa4f4c7bd328e7f9991e5a268b6f5dbcd7b9dee553924563bc.

## Prior experiment controls (kept separate)

The Nov. 24 implementation receipt records 44 passed tests and 8 passed subtests, plus a separate 25-rule end-to-end smoke with 8 policies, 24 pipeline-arm executions, and 6 complete measured pairs. The receipt says the smoke used an earlier frozen snapshot before reporting/preservation-status refinements. These controls are not requested-size experiment results, and this packaging task does not rerun or pool them.

## Current package checks

- The package CLI list command exited 0 and reports the current corpus-scaling default as 100/1,000 rules. Doctor identified Python 3.14.5, Z3 4.16.0, defusedxml 0.7.1, and Java/javac 21.0.13.1. Round 2 reports unsupported on this macOS host because /proc/cpuinfo is absent.
- Parsed 32 packaged Python source files with Python's AST parser. No pytest suite was run for this packaging pass.
- Rebuilt the packaged generator JAR from the included Java source with JDK 21. Generator-only runs passed for the 100- and 1,000-rule presets; each produced exactly four policies with the requested source-rule count. A temporary 10,000-rule generator smoke was run while preparing the bundle; its configuration and output were removed when the scope was narrowed. No 10,000-rule run or generated data is included in this bundle.
- The packaged corpus-scaling default and run instructions use only 100 and 1,000 rules. No full pipeline comparison or scaling campaign was run while packaging.
- Final ZIP contains 446 files. The ZIP CRC test passed, every embedded MANIFEST.sha256 digest matched its archived file, and the sibling checksum file records the archive SHA-256.
