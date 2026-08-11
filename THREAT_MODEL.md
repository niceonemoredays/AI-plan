# Threat model

## Security goal

AgentPermit helps a maintainer notice when an AI agent extension gains a new
security-relevant capability between reviewed revisions. It also provides
line-level evidence for obvious dangerous patterns in a first-time scan.

## Assets at risk

- source code and other local files available to an agent;
- API keys, cloud credentials, SSH keys, tokens, and environment secrets;
- the operator's shell privileges and network identity;
- repositories, releases, CI credentials, and downstream users who trust an
  extension update;
- integrity of agent instructions, generated code, and maintenance workflows.

## Untrusted inputs

Agent Skills and instructions are untrusted even when they are Markdown. Plugin
manifests, MCP configuration, helper scripts, generated files, pull requests,
forks, package updates, and copied examples are also untrusted. A third-party
contributor or compromised maintainer account can modify any of these inputs.

## Trust boundaries

1. **Target tree to scanner:** AgentPermit treats file bytes as data. It does
   not import modules, resolve packages, launch MCP servers, or execute scripts.
2. **Scanner to report:** potential credential evidence is redacted. Reports
   can still disclose file names, domains, environment variable names, and
   capability metadata, so they should be handled as repository security data.
3. **Baseline to update:** a committed lockfile records what reviewers accepted.
   Changing the lockfile is an approval event and must not be automated in the
   same untrusted pull request that changes the extension.
4. **Policy to CI:** policy and workflow files are security controls. Branch
   protection and code owners should require independent review of changes to
   them.
5. **Governance documents to distilled brief:** recognized documentation is
   parsed as data and never executed. Suspicious blocks are quarantined, and
   sensitive-looking values and local paths are redacted. Allowlisted file
   names do not prove authorship, so a human must review the brief before using
   it as agent context.

## Addressed attack classes

- prompt instructions that override safeguards or conceal actions;
- credential collection and outbound transfer;
- destructive filesystem commands and privileged or persistent changes;
- remote code execution pipelines, dynamic evaluation, and unpinned package
  execution;
- permission expansion through new commands, domains, environment variables,
  or extension files;
- visual deception using invisible and bidirectional Unicode controls.

## Known limitations

Static patterns cannot determine intent or complete runtime behavior. Findings
can be false positives in documentation and tests. String construction,
encoding, downloaded content, generated commands, native binaries, language
features not covered by the rules, and indirect prompt injection can evade
detection. AgentPermit currently skips symbolic links, binary files, oversized
files, and unsupported extensions; every skip appears in JSON output.

A malicious contributor may weaken policy, replace the lockfile, disable CI,
or modify the scanner in the same pull request. Protect these files with review
rules. Lockfile schema v2 detects direct edits with a canonical SHA-256 digest,
but the digest is not a signature: a writer can recompute it. A clean scan is
not a security warranty.

## Safe operating guidance

- scan untrusted content before installation and never execute a sample to
  validate a finding;
- review policy and lockfile changes separately from extension changes;
- run agents in a sandbox with narrowly scoped filesystem, network, and
  credential access;
- pin dependencies and actions to reviewed versions or immutable digests;
- combine AgentPermit with secret scanning, dependency review, SAST, provenance
  verification, and runtime monitoring.
