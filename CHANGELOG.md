# Changelog

## Unreleased

- `cindertrace adx upload / tables / drop`: put the lab's fake Defender data, planted attacks
  included, into an Azure Data Explorer test database as real tables (only in its own `cindertrace` folder).
- Integration test that runs every hunt on that data in Azure and in the lab and compares the answers.
- The lab now treats a missing string as `""`, as Kusto does (strings are never null there).

## 0.1.0 (2026-12-11): first official version

The start of cindertrace.

- Query building: tables as classes, pipe syntax and method chaining, escaped literals, let hoisting,
  let-functions, multi-assignment, ~40 tabular operators.
- Validation: column tracking through every step, join keys, aggregation checks, lint for time filters,
  `has` vs `contains`, join kinds.
- Lab: an interpreter with Kusto semantics, ~190 functions and all 42 aggregations, linked fake
  Defender data, planted attack scenarios.
- Data layer: Hearth tables, views, CSV mapping, SQLite store with exact filter pushdown.
- Engines: Defender XDR advanced hunting, Sentinel / Log Analytics, Azure Data Explorer, all over
  their REST APIs with built-in Microsoft sign-in (browser, device code, client secret).
  No dependencies outside the standard library.
- Hunt library: 15 parameterized hunts.
- CLI: `cindertrace hunts | show | check | lab | run | login | logout | schema | csv`.
- Integration tests that compare the lab with real Kusto engines (docs/TESTING.md).
