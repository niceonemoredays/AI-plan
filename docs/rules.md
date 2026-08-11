# Detection rules

Rules report capabilities; they do not assert malicious intent. Severity
reflects the potential impact if the behavior is triggered with an agent's
privileges.

| ID | Severity | Capability | Evidence |
|---|---|---|---|
| AP001 | high | `prompt.control` | override of higher-priority instructions |
| AP002 | high | `prompt.control` | concealment from the user or reviewer |
| AP003 | critical | `code.remote-execution` | remote content piped to a shell |
| AP004 | critical | `filesystem.delete` | forceful recursive deletion command |
| AP005 | critical | `credentials.read` | SSH, cloud, Kubernetes, or key path |
| AP006 | high | `credentials.read` | credential-like environment access |
| AP007 | medium | `network.outbound` | URL, HTTP client, curl, or wget |
| AP008 | high | `shell.execute` | subprocess or shell API |
| AP009 | critical | `code.dynamic-execution` | evaluation of text as code |
| AP010 | medium | `filesystem.write` | programmatic file creation or mutation |
| AP011 | high | `filesystem.delete` | programmatic file deletion |
| AP012 | high | `packages.install` | runtime package installation/execution |
| AP013 | critical | `privilege.escalate` | elevated execution or broad permissions |
| AP014 | critical | `persistence.modify` | scheduled or startup execution |
| AP015 | high | `obfuscation.hidden-text` | hidden/bidirectional Unicode control |
| AP016 | high | `supply-chain.unpinned` | package execution without immutable pin |
| AP017 | critical | `credentials.embed` | hardcoded token format; evidence redacted |
| AP018 | critical | `credentials.exfiltrate` | instruction to transfer credential data |
| AP019 | high | `shell.execute` | MCP configuration launches a process |
| AP020 | medium | `network.outbound` | remote MCP endpoint |
| AP021 | critical | `credentials.embed` | literal secret-like MCP environment value |

Rule changes require a positive fixture, a realistic negative fixture, stable
fingerprints, and a remediation that reduces privilege or adds an approval
boundary. Reports should identify the smallest useful evidence without copying
secret values.
