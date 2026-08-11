# AgentPermit

AgentPermit is a zero-runtime-dependency CLI that makes permission expansion and
project operating rules reviewable. It scans Agent Skills, plugin bundles, MCP
configuration, instruction files, and supporting scripts without executing the
target. It records a capability baseline and fails CI when an update introduces
new shell, filesystem, network, credential, package-install, dynamic-code, or
persistence behavior.

> **Project status:** v0.4 is an early, usable release. Detection is
> best-effort and can produce false positives or miss context-dependent
> behavior. A clean report is not proof that an extension is safe.

## Why this exists

Traditional dependency scanners answer which package versions are present.
Malware scanners try to decide whether content is malicious. Agent extensions
need an additional review boundary: **what can this version cause an agent to
do that the reviewed version could not?**

A one-line Skill change can ask an agent to read an API key. A plugin update can
add an unpinned `npx` MCP server. A helper script can introduce outbound network
access or recursive deletion. AgentPermit gives maintainers a deterministic,
line-level capability diff before that change inherits the user's privileges.

## What it detects

- prompt hierarchy overrides and operator concealment;
- shell/subprocess execution and remote-content-to-shell pipelines;
- file writes, recursive deletion, sensitive credential paths, and environment
  secret access;
- outbound domains, runtime package installation, and unpinned execution;
- dynamic evaluation, privilege escalation, persistence mechanisms, and hidden
  Unicode controls;
- MCP process commands, remote endpoints, and literal credentials in JSON or
  JSONC config, including nested plugin wrappers and common field variants;
- hardcoded credential formats, with evidence redacted from reports.

Every finding has a stable fingerprint, exact file and line, capability class,
severity, evidence, and remediation. Reports support terminal text, JSON,
Markdown, SARIF 2.1.0, and escaped GitHub workflow annotations.

## Install and run

The repository version requires Node.js 20 or newer and has no package
dependencies:

```bash
git clone https://github.com/niceonemoredays/AI-plan.git
cd AI-plan
node bin/agent-permit.js scan path/to/skill
```

For a global development command:

```bash
npm link
agent-permit scan path/to/plugin --format markdown --output report.md
```

Scan a deliberately unsafe fixture to see the evidence model:

```bash
node bin/agent-permit.js scan examples/dangerous-skill
```

The command exits `0` by default after reporting. Use `--fail-on high` to make a
single scan act as a CI gate.

## Review capability drift

Create and manually review the initial baseline:

```bash
agent-permit init .
agent-permit lock path/to/extension --output .agent-permit.lock.json
```

Commit the policy and reviewed lockfile. Later updates are checked with:

```bash
agent-permit check path/to/extension \
  --lock .agent-permit.lock.json \
  --policy agent-permit.policy.json
```

`check` fails when it sees:

- a new finding at or above `failOnSeverity`;
- a newly introduced capability or resource when
  `failOnCapabilityDrift` is enabled; or
- a denied capability, non-allowlisted domain, or non-allowlisted credential
  environment variable.

An exception must identify a rule, file, or exact fingerprint and include a
review reason. Optional expiry dates prevent permanent waivers.

Lockfile schema v2 includes a canonical SHA-256 digest over its approval data.
Direct edits or truncated files fail validation. The digest is tamper-evident,
not an author signature: anyone who can replace the lock can recompute it, so
policy and baseline changes still require independent review. When upgrading a
schema v1 baseline, review a current scan before deliberately regenerating it.

## Distill project, Skill, and digital-human standards

Create a compact, source-attributed brief from recognized project governance
documents:

```bash
agent-permit distill . --format markdown --output project-standards.md
```

`distill` extracts normative statements such as required checks, prohibited
operations, contribution rules, security boundaries, and release procedures.
It also condenses `SKILL.md` metadata, triggers, workflows, inputs, outputs, and
guardrails, plus digital-human identity, voice, values, behavior, and boundaries
from conventional `PERSONA.md`, `CHARACTER.md`, `IDENTITY.md`, `VOICE.md`,
`SOUL.md`, and `DIGITAL_HUMAN.md` files.

Every clause cites its source file, line, and type (`governance`, `agent-skill`,
or `digital-human`). Root governance files, scoped `AGENTS.md`, and narrowly
named standards under `docs/` are recognized; arbitrary Markdown is not treated
as authoritative. Scanner-only `.agent-permitignore` entries do not silently
remove governance sources. Test, fixture, and example trees are excluded from
project-wide source selection.

The command is local and deterministic: it makes no network request, executes
no code block, and requires no API key. Possible credentials, personal email
addresses, and local absolute paths are redacted. Blocks that trigger prompt
override, concealment, credential-exfiltration, hardcoded-secret, or hidden
Unicode rules are quarantined without copying their content. The result remains
a review candidate, not a new trust root.

See [docs/distill.md](docs/distill.md) for source selection, extraction limits,
and the output trust model.

## Audit project practices

Check the repository-visible controls expected of an open-source agent project:

```bash
agent-permit standards . --format markdown
agent-permit standards . --strict
```

The versioned `oss-agent-v1` profile covers licensing, security reporting,
contribution and conduct guidance, maintainer ownership, threat modeling,
automated tests, explicit CI token permissions, dependency updates, release
discipline, capability baselines, and named reviewers for sensitive controls.
Every result includes observable file evidence or a concrete remediation.

Errors fail the command; `--strict` also fails warnings. The audit reads local
repository files only. It cannot verify branch protection, hosting settings,
account security, or actual runtime enforcement, and a passing score is not a
security certification.

## GitHub Actions

After committing a reviewed policy and lockfile:

```yaml
name: Agent capability review
on: [pull_request]

permissions:
  contents: read

jobs:
  agent-permit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: niceonemoredays/AI-plan@v0.4.0
        with:
          path: skills
          lock: skills/.agent-permit.lock.json
          policy: skills/agent-permit.policy.json
```

The Action defaults to `format: github`, producing line-level annotations on
the pull-request diff. Workflow-command control characters, delimiters, and
line breaks are escaped before output. Set `format: pretty` for a conventional
log or use SARIF for GitHub Code Scanning.

For GitHub Code Scanning, run `scan --format sarif --output
agent-permit.sarif` and upload the file with GitHub's official SARIF upload
action. Use a read-only token unless the upload job specifically needs
`security-events: write`.

## Security properties

- AgentPermit reads regular text files only; it never imports, evaluates, or
  launches the target.
- Symbolic links are skipped so scans do not escape the selected tree.
- Binary and oversized files are skipped and reported; file-count and size
  limits bound resource use.
- Possible secrets and hidden control characters are redacted or rendered
  visibly in terminal, JSON, Markdown, SARIF, and GitHub annotation evidence.
- The CLI uses only Node.js standard-library modules, reducing its own
  transitive supply-chain surface.

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries and known gaps.

## Scope and non-goals

AgentPermit is a static capability inventory and change gate. It does not
sandbox an agent, prove author identity, verify package signatures, replace a
general SAST/SCA/secret-scanning suite, or determine intent. Runtime behavior,
indirect prompt injection, generated commands, native binaries, and obfuscated
payloads can evade static inspection. Use it as one layer in a review,
sandboxing, least-privilege, and provenance strategy.

## Contributing

Bug reports, false-positive fixtures, new ecosystem adapters, and narrowly
tested detection rules are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md) before opening an issue or pull request.

AgentPermit is available under the [MIT License](LICENSE).
