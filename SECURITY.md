# Security policy

## Supported versions

Security fixes are applied to the latest release line of `main`.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability.

Open a regular (public) issue titled "Private security contact requested"
with no vulnerability details — maintainers will reply there and create a
private channel (GitHub security advisory or private fork) for the report.
Include what you can share safely in that first message: nothing beyond the
request for a private channel is required.

When reporting, please include the affected version, the rule or command
involved, and reproduction steps once in the private channel.

## Scope notes

`adarga` changes security-relevant configuration on hosts by design. A
vulnerability includes:

- bypassing or weakening the journal/rollback guarantees,
- running remediation without the user's confirmation or selection,
- rule parsing that could execute unexpected commands or escape templates.

Reports about the security impact of the hardening rules themselves (rather
than the tool) are welcome as normal public issues.
