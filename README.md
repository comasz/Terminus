# Terminus

A read-only auditor for on-premises network boundaries. Terminus reads your firewall and router configurations and your traffic records, and shows where your allowlisting is unapproved, too permissive, missing, or letting environments talk to each other when they should not.

It never changes a device, never sends test traffic, and only ever uses read access.

The name comes from Terminus, the Roman god of boundaries, whose marker stones could not be moved. Terminus checks that your network's boundaries are where you decided they should be.

## Status

Early development. The foundations and the read-only collection layer are being built first. Nothing is usable yet. The [`docs/`](docs/) folder describes the full system, and the [development guide](docs/development.md) sets the build order and the rules every change must follow.

## The four questions it answers

1. **Is anything allowed that nobody approved?** You keep a register of approved flows, each with an owner, a reason and an expiry date. Any firewall or ACL rule that permits traffic outside that register is flagged as **unapproved allowlisting**.
2. **Is anything allowed far more widely than it needs to be?** Rules open to any source, any destination, any service or any port, very wide address ranges, exposed management ports, and rules that are shadowed or redundant are flagged as **over-permissive allowlisting**.
3. **Where is there no allowlisting at all?** Zones and interfaces with no filter, default-permit policies, missing egress filtering and segments that can reach everything are flagged as **missing allowlisting controls**.
4. **Which environments can reach each other?** Using an environment map (prod, staging, dev, shared) built from a settings file, NetBox and firewall zones, Terminus flags **cross-environment connections**: both paths the rules would allow, and traffic actually seen in NetFlow/IPFIX, firewall logs and Zeek connection logs.

## How it works

- **Read-only collection.** Configurations are pulled from devices with a read-only account, through a single guarded layer that only runs an approved list of read commands per vendor. Anything that could change a device is refused before it is sent.
- **Offline analysis.** Configurations are analysed with [Batfish](https://github.com/batfish/batfish), which models what each rule actually permits without touching the network.
- **Observed traffic.** Flow records and logs show which permitted paths are really used, which rules are never used, and which connections cross environment boundaries.
- **Evidence for every finding.** Each finding links to the exact rule, the config it came from, and the traffic that supports it.

Supported first: Palo Alto PAN-OS, Cisco ASA / IOS / NX-OS, and Juniper SRX / Junos.

## Safety by design

- Read access only, enforced in code by a command allowlist, not just by the account's permissions.
- No scanning or probing. Terminus never sends traffic to the network it audits.
- Secrets inside configurations (password hashes, keys, SNMP communities) are redacted before anything is stored or shown.
- Device credentials come only from the environment or a secrets store and are never logged.

See [SAFETY.md](SAFETY.md) for the rules that are never broken.

## Documentation

| Doc | What it covers |
| --- | --- |
| [Safety and acceptable use](SAFETY.md) | Read-only guarantees, credential and config handling, rules that are never broken |
| [Development guide](docs/development.md) | Build order, the rules every change follows, code conventions |
| [01 Collection spec](docs/01-collection-spec.md) | Read-only device access, the command guard, redaction, flow and log ingestion |
| [02 Analysis spec](docs/02-analysis-spec.md) | Environment model, approved-flow register, the four finding families, Batfish integration |
| [03 Dashboard spec](docs/03-dashboard-spec.md) | Screens, boundary map, findings, approvals |
| [04 Dev tooling](docs/04-dev-tooling.md) | Task runner, CI checks |

## Contributing

Contributions are welcome under the terms in [CONTRIBUTING.md](CONTRIBUTING.md), including the Developer Certificate of Origin sign-off. Please also read the [Code of Conduct](CODE_OF_CONDUCT.md). Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

Names of network vendors, products and projects are used only to describe compatibility. They are trademarks of their owners, and this project is not affiliated with or endorsed by any of them.
