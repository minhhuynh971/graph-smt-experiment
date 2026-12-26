# Independent complete-source controls

controls.json contains hand-specified parsed domains and permitted index tuples. Every unlisted tuple is denied. XML fixtures are complete documents. Positive fixtures use no importer-derived oracle. Tests load fixed expected sets, import each source, and compare graph and SMT decisions over every finite-domain tuple. Negative fixtures record independent intended rejection boundaries.

The three-value comparison truth tables are explicit constants in build_fixtures.py, which imports no production module. Hierarchy membership and declared ordinal order are artifact extensions. This is a targeted assurance suite, not a full raw-XACML evaluator.
