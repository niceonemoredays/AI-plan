# Changelog

All notable changes to AgentPermit are documented here.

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
