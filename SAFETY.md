# Safety and acceptable use

**Read this before connecting Terminus to any device. These rules override every other document and every code path when they conflict.**

Terminus audits network boundaries using read access only. It is meant for networks you operate or are explicitly authorized to audit. Accessing network devices without authorization is illegal in most countries, even with read-only intent.

## Read-only, enforced in code

Terminus must never be able to change a device, even if it is given an account with more rights than it needs.

- **One guarded connection layer.** Every connection to a device goes through a single module, the device gateway. No other code opens an SSH session or calls a device API.
- **Command allowlist.** The gateway holds, per vendor, the exact list of read commands and API calls Terminus may use (for example `show running-config`, `show configuration | display set`, or the PAN-OS API's configuration *show* and *export* operations). Any command not on the list is refused before it is sent, and the refusal is logged.
- **No configuration mode.** Commands that enter configuration or edit mode, commit, save, reload, clear, debug, copy, delete, or run privileged exec escalation are refused, whatever the allowlist says.
- **Least-privilege accounts.** Device accounts should be read-only roles on the device itself (a read-only admin role, a `read-only` login class, privilege level 1 plus specific show commands). The command allowlist is a second, independent line of defence, not a replacement.
- **No traffic generation.** Terminus never scans, pings, probes or sends test packets into the audited network. Reachability is computed from configurations, and usage is learned from records the network already produces.

## Handling configurations and credentials

- **Configs are sensitive.** Device configurations contain password hashes, pre-shared keys, SNMP community strings, certificates and private keys. Terminus redacts them as the first step after collection, before anything is stored, indexed, displayed or sent to any other component.
- **Raw configs are kept only if the operator enables it,** encrypted at rest, and never shown in the dashboard.
- **Credentials** come only from environment variables or a secrets store. They are never printed, logged, stored in the database, or included in errors.

## Rules that are never broken

- **No write path.** No code path, task, script or tool sends a command or API call outside the gateway's read allowlist. No feature ever changes, pushes or "fixes" a device configuration. Terminus reports; people change devices.
- **No probing.** Nothing sends packets to the audited network.
- **No secrets anywhere they don't belong.** Never commit `.env`, device credentials, raw configs, flow data, logs or databases. Never log a credential or an unredacted config.
- **No real network data in the project.** No real hostnames, IP addresses, configs, rules or findings in code, tests, docs, examples or commit messages. Use reserved example values only: `example.com`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, and private ranges in hand-written synthetic configs.
- **AI never acts.** If an optional AI explainer is added, it may summarise and explain findings. It never connects to a device, never runs a command, and never approves a flow.
- **Approvals are human.** Only the operator adds, renews or removes entries in the approved-flow register.

## Reporting a safety problem

Any way to make Terminus send a non-allowlisted command, change a device, send traffic into the audited network, or leak a credential or unredacted config is a security vulnerability. Report it privately through [SECURITY.md](SECURITY.md), not a public issue.
