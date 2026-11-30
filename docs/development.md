# Development guide

How Terminus is built, and the rules every change must follow. Read it before writing code or opening a pull request.

## Read first, in this order

1. [README.md](../README.md) for what the project is.
2. [SAFETY.md](../SAFETY.md). Its rules override anything else when they conflict.
3. [01-collection-spec.md](01-collection-spec.md), then [02-analysis-spec.md](02-analysis-spec.md).
4. [03-dashboard-spec.md](03-dashboard-spec.md) and [04-dev-tooling.md](04-dev-tooling.md).

## Build order

Build in this order. Each phase ends with passing tests and a short summary of what changed, so the owner can check it.

1. **Foundations.** Python package, settings loader, linting, type checks, tests, CI, task runner.
2. **Device gateway.** The single read-only connection layer: per-vendor command allowlists, the configuration-mode refusal rules, credential loading, and an audit log of every command. Nothing else talks to a device.
3. **Redaction.** Per-vendor redaction of secrets in configurations, applied before storage. Tested against hand-written synthetic configs full of fake secrets.
4. **Config collection.** Scheduled read-only pulls for PAN-OS, Cisco ASA / IOS / NX-OS and Juniper SRX / Junos through the gateway, stored as redacted snapshots with timestamps.
5. **Environment model.** The settings-file map of subnets, VLANs and zones to environments, then NetBox import, then zone-name inference, with clear precedence.
6. **Approved-flow register.** A reviewed, version-controlled register of approved flows with owner, reason and expiry.
7. **Configuration analysis.** Batfish integration: load snapshots, extract rules, compute permitted paths. Then the four finding families from configuration.
8. **Observed traffic.** NetFlow/IPFIX, firewall traffic logs and Zeek connection logs, normalised into one flow model, then cross-environment and rule-usage findings from real traffic.
9. **API and dashboard.** A read-mostly API and a Next.js dashboard: boundary map, findings, register, collection status.
10. **Reports and export.** Evidence-linked reports and diffs between snapshots.

## Rules that are never broken

These restate [SAFETY.md](../SAFETY.md) for people writing code. The safety doc wins if they ever differ.

- **The device gateway is sacred.** Every device connection goes through it, and it only sends allowlisted read commands. No other module imports an SSH or device-API client. A change that weakens the allowlist or the configuration-mode refusal is never acceptable.
- **No write path, no probing.** Nothing changes a device and nothing sends traffic into the audited network.
- **Redact first.** Configurations are redacted before storage, indexing, display or analysis. Unredacted text never reaches the database, the logs or the dashboard.
- **No secrets or network data in the repo.** Never commit `.env`, credentials, raw or redacted configs from real devices, flow data, logs or databases. Tests use small hand-written synthetic configs and flows.
- **No real network data.** Only reserved example values: `example.com`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, plus private ranges inside synthetic configs. Never a real hostname, IP, rule or finding, including in tests and commit messages.
- **Settings, not constants.** Every threshold, port list, schedule, environment rule and severity weight lives in a settings file with documented defaults.
- **Licences.** Only add dependencies under licences compatible with Apache-2.0 (MIT, BSD, ISC, Apache-2.0, MPL-2.0). LGPL libraries are acceptable only as unmodified, separately installed dependencies, listed in NOTICE. No GPL or AGPL in the application. Batfish runs as its own service and is used through its client.

## Conventions

- **Back end:** Python 3.12+, fully typed (mypy strict), with clear module boundaries: `gateway` (device access, allowlists, audit), `redact`, `collect`, `envmodel`, `register`, `analysis` (Batfish and rule logic), `flows` (NetFlow/IPFIX, firewall logs, Zeek), `findings`, `api`.
- **Frontend:** Next.js and TypeScript, served alongside the API. The dashboard reads the API; it never connects to a device.
- **Tests for every rule.** Especially the gateway: prove that a non-allowlisted command is refused, that configuration-mode commands are refused for every vendor, and that no other module can reach a device. Batfish is mocked in unit tests; tests that need a real Batfish service are marked as integration tests and skipped when it is not running.
- **Plain language.** Findings explain what is allowed, why it matters, and what a tighter rule would look like, with the evidence.
- **One audit record per device action.** Every command sent through the gateway is logged with device, command, time and outcome, never with credentials.
- Use the task runner commands in [04-dev-tooling.md](04-dev-tooling.md) rather than ad hoc shell commands.
