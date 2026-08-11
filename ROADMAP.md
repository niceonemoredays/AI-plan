# Roadmap

Roadmap items are proposals, not promises. Issue evidence and contributor
capacity determine priority.

## Near term

- publish reproducible npm artifacts through trusted publishing;
- expand negative fixtures and measure precision on public extension corpora;
- add parsers for YAML and TOML plugin or MCP manifest variants;
- add conflict detection across distilled project, Skill, and persona rules;
- document compatibility windows for future policy and lockfile schemas.

## Later exploration

- Sigstore attestations for reviewed lockfiles and release artifacts;
- provenance checks for remote skill, plugin, MCP, npm, and Python sources;
- optional AST adapters where regex evidence is too noisy;
- a benchmark corpus of permission-expansion changes with independently
  reviewed labels;
- runtime trace comparison as a separate, sandboxed component. The static CLI
  will continue to avoid executing untrusted targets.
