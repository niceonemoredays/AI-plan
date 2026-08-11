# Security policy

## Supported versions

Security fixes are provided for the latest tagged minor release. Before the
first stable release, fixes may include rule or lockfile schema changes that are
documented in the changelog.

## Reporting a vulnerability

Do not open a public issue containing an exploit, credential, or unredacted
sensitive path. Use this repository's GitHub **Report a vulnerability** flow to
open a private security advisory. If private reporting is unavailable, open a
minimal issue asking the maintainer to enable a private channel; omit technical
details until a private channel is established.

Include the affected version, operating system, minimal reproduction, impact,
and whether the issue causes target code execution, scan-boundary escape,
secret disclosure, policy bypass, or incorrect CI success. Test only against
systems and credentials you control.

The maintainer will acknowledge a complete report when practical, investigate
it, coordinate a fix and disclosure, and credit the reporter unless anonymity
is requested. No response-time guarantee is made by this volunteer project.

## Highest-priority issues

- executing or importing any scanned target content;
- following a symbolic link outside the selected target;
- emitting a matched secret in any report format;
- accepting unsupported or malformed policy/lock data in a way that bypasses a
  configured gate;
- command injection through CLI paths, action inputs, report paths, or evidence;
- dependency or release compromise affecting distributed artifacts.
