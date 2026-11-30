# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button on this repository's Security tab. Do not open a public issue, and never include real credentials, configurations, addresses or flow data in a report.

You should get a first reply within 7 days. Please give the maintainers reasonable time to fix the problem before disclosing it publicly.

## In scope

- Any way to make Terminus send a command or API call outside the gateway's read allowlist.
- Any way to change a device, or to send traffic into the audited network.
- Leaks of credentials, unredacted configuration secrets or flow data through logs, errors, the dashboard or the API.
- Gaps in redaction that let a secret from a configuration be stored or shown.
- Any way for someone other than the operator to read the dashboard or control collection.

## Supported versions

Until version 1.0, only the latest release and the main branch receive fixes.

## Hardening checklist for self-hosters

- Give Terminus device accounts with read-only roles on the devices themselves; the command allowlist is a second line of defence, not the only one.
- Keep credentials in `.env` or a secrets manager, never in the repo, and rotate them regularly.
- Restrict the management network so only the Terminus host can reach device management interfaces with its account.
- Serve the dashboard over HTTPS only, behind its login with two-factor authentication.
- Keep raw-config storage off unless you need it; if on, keep it encrypted.
- Apply updates promptly.
