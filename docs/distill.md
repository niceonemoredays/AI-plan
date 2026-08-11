# Distillation reference

`agent-permit distill` produces a compact review artifact from selected Markdown
sources. It is deterministic extraction, not model-generated summarization.
The command performs no network request, executes no document content, and
requires no credential.

## Source types

| Type | Recognized files | Extracted material |
|---|---|---|
| `governance` | root README, AGENTS, CONTRIBUTING, SECURITY, GOVERNANCE, MAINTAINERS, RELEASING, and narrowly named `docs/` standards | normative requirements, prohibitions, recommendations, and process boundaries |
| `agent-skill` | `SKILL.md` | name and description metadata, purpose, triggers, inputs, outputs, workflows, constraints, safety, and guardrails |
| `digital-human` | PERSONA, CHARACTER, IDENTITY, VOICE, SOUL, and DIGITAL_HUMAN Markdown variants | identity, voice, tone, style, values, behavior, goals, and boundaries |

Project-wide discovery excludes test, fixture, and example trees. A direct scan
of a Skill or persona directory still recognizes files at that target root.
Scanner-only `.agent-permitignore` entries do not remove governance sources.

## Integrity and privacy rules

- each clause includes a stable identifier, category, strength, source type,
  repository-relative path, heading, and line;
- repeated normalized clauses are collapsed and each source contributes at
  most 24 clauses;
- code fences are never copied as project rules;
- source blocks matching AP001, AP002, AP015, AP017, or AP018 are quarantined
  without copying their text;
- possible live credentials, personal email addresses, local home paths, and
  Windows absolute paths are redacted;
- allowlisted names narrow the input surface but do not establish authorship.

Review the generated brief and its cited source diff before using it as agent
context. A contributor who can modify a governance, Skill, or persona file may
still write manipulative text that no static detector recognizes.
