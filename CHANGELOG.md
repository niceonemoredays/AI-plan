# Changelog

All notable changes to AgentPermit are documented here.

## 0.4.0 - 2026-08-12

### Added

- add escaped GitHub workflow-command annotations with file, line, column,
  severity, rule, capability, and redacted evidence;
- add lockfile schema v2 with a canonical SHA-256 integrity digest over
  approval data.

### Security

- escape percent signs, delimiters, line breaks, and control characters before
  writing annotations so findings cannot inject additional workflow commands;
- render hidden Unicode controls visibly in evidence and fail closed on direct
  lockfile edits or legacy lock schemas.

## 0.3.0 - 2026-08-12

### Added

- extend `distill` to source-typed Agent Skill and digital-human/persona
  specifications, including safe metadata and bounded workflow extraction;
- parse comments and trailing commas in JSONC without evaluation, and discover
  nested plugin MCP server containers plus common endpoint/environment fields.

### Changed

- validate policy and lockfile fields, types, safe relative paths, digests,
  selectors, uniqueness, and unknown keys before using security decisions;
- compare repeated finding fingerprints as a multiset so duplicated risky
  behavior cannot be hidden behind an already reviewed occurrence.

## 0.2.1 - 2026-08-12

### Added

- add a versioned `oss-agent-v1` standards audit with evidence-backed checks
  for repository governance, security, verification, maintenance, and
  supply-chain controls;
- add `--strict` enforcement, JSON and Markdown output, a project code of
  conduct, and CODEOWNERS coverage for sensitive controls.

## 0.2.0 - 2026-08-12

### Added

- add `agent-permit distill` to create a compact, source-attributed project
  standards brief from allowlisted governance documents;
- quarantine suspicious instruction or credential blocks without copying their
  content, and redact possible credentials, personal email addresses, and local
  absolute paths from extracted clauses.

## 0.1.1 - 2026-08-12

### Fixed

- expose all 21 built-in detectors through `agent-permit rules` and SARIF rule
  metadata, including Unicode and structured MCP findings.

## 0.1.0 - 2026-08-11

### Added

- static scanning for instruction, shell, filesystem, network, credential,
  package, dynamic-code, privilege, persistence, Unicode, and MCP risks;
- deterministic capability summaries and redacted evidence;
- reviewed lockfiles and CI checks for capability/resource drift;
- JSON policy with deny lists, domain/environment allowlists, exceptions, and
  scan limits;
- terminal, JSON, Markdown, and SARIF 2.1.0 reports;
- zero-dependency Node.js CLI, composite GitHub Action, fixtures, tests, threat
  model, security policy, and contribution guidance.
