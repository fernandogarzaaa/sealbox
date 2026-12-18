# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- NeXus model gateway (docs/gateway.md, `python -m sealbox.gateway`): loopback OpenAI- and Jev-compatible egress
  that masks every identifying value (DuckDB dictionary of the Ostendo TEST clone: exact, normalised, company core
  and short names, whole-word short values, one-edit fuzzy; plus patterns, context names and bank details) in every
  string incl. tool-call arguments and Jev option keys, turns tokens in answers back, records every call in DuckDB
  with tokenized payloads only, holds the keys, daily caps, OCR-only pictures. Independent leak checker and a
  real-data leak harness (eval/gateway_leak_harness.py). DuckDB pinned 1.5.6 (requirements-gateway.txt).
- textscan: hyphenated surnames with a capital after the hyphen ("Strickland-Oyelaran") count as name words.
- NeXus fit (docs/nexus.md): `sealbox ingest-preset ostendo <dir>` ingests the Ostendo data pack (19 tables +
  Zoe's CSVs) with typed columns and per-field modes (`tokenize | clear | deny`) in `<vault>/nexus.yaml`.
- Typed, stable, model-friendly tokens (`[PERSON_NAME_1a2b3c4d]`, `[EMAIL_5e6f7a8b@acme.com.au]`,
  `[ADDRESS_...]` for street lines with suburb/state/postcode in clear); business fields stay in clear by default.
  Opt-in `--pass-through` profile (all clear except bank/password-like fields).
- Row-level MCP tools behind the gate, budgets and audit: `resolve_customer`, `get_entity`, `stock_for`,
  `price_for`, `tokenize_text` (free-text PII tokenization for inbound e-mails).
- Local-only owner API for detokenization (`POST 127.0.0.1:8766/v1/detokenize`, owner key file, loopback
  only, never an MCP tool), `sealbox owner-key init`, `sealbox owner-api`, `serve --owner-port`,
  `detokenize --json`, and `sealbox.nexus.detokenize()`.

### Changed
- run_sql loads only the tables a query names; `pii_action: allow` (pass-through profile only).

## [0.1.0] - 2026-10-13

First tagged release (alpha).

### Added
- Compute-to-data MCP server: agents run SQL and Python against an encrypted vault without the raw rows leaving it.
- SQL AST guard, k-anonymity / differential-privacy egress gate (aggregates, STDDEV/VARIANCE, CASE bucketing), session-wide leak accounting with winnowed fingerprints.
- Namespaced subprocess sandbox for agent Python (Linux `unshare`; rlimits + audit hook elsewhere, with a warning).
- Red-team eval (56 attacks / 0 leaks in the committed results), mutation-hardened tests, Dockerfile, Claude Desktop config, SECURITY.md.

### Changed
- CI runs lint/type/tests on pushes to `main` and on pull requests; the Docker smoke job stays manual.

### Known limitations
- `require_network_isolation` defaults to `False`: where `unshare -rn` is unavailable (macOS, Windows, most containers) agent code runs without a namespace boundary (a warning is logged). Set it to `True` in production.
