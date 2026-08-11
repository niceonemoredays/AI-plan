# Contributing

AgentPermit welcomes focused issues and pull requests that improve reviewable
security evidence for AI agent extensions.

## Before opening a change

1. Search existing issues and describe the real extension format or attack
   pattern involved.
2. For a detection rule, provide a minimal malicious fixture and a realistic
   safe fixture that must not match.
3. Explain the capability, severity, evidence, likely false positives, and a
   concrete remediation.
4. Keep target analysis static. A scanner change must never execute, import, or
   resolve dependencies from the fixture.

## Local checks

Node.js 20 or newer is required. The project has no package dependencies.

```bash
npm install
npm run check
npm run test:coverage
```

Pull requests should update documentation when they add a command, policy key,
report field, or supported extension format. Schema changes require migration
notes and tests. Changes to policy, lock handling, path traversal, redaction,
or GitHub Actions should include an explicit security rationale.

## Review expectations

Maintainers may request narrower patterns or more negative fixtures when a rule
would generate noisy results. Tests must be deterministic and must not use live
credentials, external services, or execute malicious samples. By contributing,
you agree that your contribution is licensed under the repository's MIT License.
