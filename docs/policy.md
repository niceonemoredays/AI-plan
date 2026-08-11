# Policy reference

AgentPermit loads `agent-permit.policy.json` from the scan target unless
`--policy` selects another file. Unknown schema versions are rejected.

```json
{
  "schemaVersion": 1,
  "failOnSeverity": "high",
  "failOnCapabilityDrift": true,
  "denyCapabilities": ["persistence.modify"],
  "allowDomains": ["api.example.com", "*.trusted.example"],
  "allowEnvironment": ["SERVICE_API_TOKEN"],
  "ignore": ["fixtures/**"],
  "exceptions": [
    {
      "ruleId": "AP007",
      "file": "scripts/publish.js",
      "reason": "Release upload to the allowlisted registry",
      "expires": "2026-12-31"
    }
  ],
  "limits": {
    "maxFiles": 5000,
    "maxFileSizeBytes": 524288
  }
}
```

`failOnSeverity` applies to findings not present in the reviewed lockfile.
`failOnCapabilityDrift` also fails on a new capability class or resource such
as a new domain. Denied capabilities fail even if they were previously locked.
An empty allowlist means the corresponding resource is recorded but not
restricted. Once populated, every observed resource of that type must match.

Exceptions require a non-empty reason. Prefer an exact fingerprint for a
one-line waiver. A rule plus a narrow file glob is easier to maintain when
expected code moves. Set `expires` for temporary exceptions; expired exceptions
are ignored.

The lockfile is an approval artifact. Never regenerate it automatically in an
untrusted pull request. Review the ordinary code diff and the AgentPermit drift
report, then update the baseline in a separate trusted step.

## Schema validation

Unknown policy fields are rejected. Boolean, severity, limit, and array element
types are checked; duplicate allowlist entries are rejected. Ignore and
exception file patterns must remain repository-relative and cannot contain
parent traversal. A bare `*` is not accepted as a domain or environment
allowlist. Exceptions require a reason plus a narrow fingerprint, AP rule ID,
or relative file selector; expiry dates use `YYYY-MM-DD`.

Lockfiles validate generator metadata, timestamps, SHA-256 artifact digests,
relative paths, severities, AP rule identifiers, resources, line numbers, and
uniqueness. Unknown or malformed fields fail closed instead of being silently
ignored. These checks validate structure, not reviewer intent or authorship.

AgentPermit v0.4 writes lockfile schema v2. The `integrity` field is a SHA-256
digest over a canonical serialization of all approval data except the digest
itself. It detects accidental changes, partial writes, and direct edits. It does
not prove who approved the baseline because a writer can recompute the digest.
Schema v1 locks are rejected; migrate by reviewing the current scan and then
running `agent-permit lock <target> --force` in a trusted maintainer step.
