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
