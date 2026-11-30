# Dashboard specification

> Part of Terminus, licensed under Apache-2.0. The dashboard reads results; it never connects to a device. [SAFETY.md](../SAFETY.md) overrides this document.

## Purpose

One self-hosted dashboard that shows the operator how their network boundaries really look, what is wrong with them, and the evidence. Single operator, with a login and two-factor authentication.

## Screens

- **Overview.** Findings by family and severity, environments and how many paths cross between them, collection health (devices reached, last snapshot, flow sources receiving), and what changed since the last snapshot. Every number shows its "as of" time.
- **Boundary map.** Environments as boxes, with the permitted and observed connections between them. Pairs that should not talk are highlighted. Selecting a connection shows the rules that allow it and the flows seen on it.
- **Findings.** Filter by family, severity, device, environment pair and state. Each finding shows the explanation, the exact rule, the snapshot it came from, the supporting flows, and a suggested tighter rule where one applies. The operator can accept a finding with a reason and an expiry.
- **Approved flows.** The register with owners and expiry dates, which entries are used, unused or expired, and which rules implement each one. Read-only in the dashboard; the register is edited as a reviewed file.
- **Devices and snapshots.** Inventory, last collection, parse coverage from Batfish, redaction reports, and diffs between snapshots.
- **Audit.** Every command the gateway sent or refused. Exportable.
- **Settings.** Environment rules, thresholds and schedules. Credentials are never shown.

## Visual rules

- Works on a phone; dark theme by default.
- Consistent severity colours that work in both themes.
- Every jargon term (zone, ACL, shadowed rule, IPFIX) has a hover or tap definition.
- Stale data is greyed and labelled.
- No raw configuration text is ever shown unredacted.

## Tech stack

- **Front end:** Next.js and TypeScript, built to static files and served by the API service.
- **API:** Python, read-mostly. Writes are limited to finding states, acceptances and settings. No endpoint can trigger a device command outside the scheduled read-only collection.
- **Auth:** single operator, password plus two-factor, HTTPS only.

## Acceptance checklist

- [ ] The overview, boundary map and findings render from the API over synthetic data.
- [ ] Selecting a cross-environment connection shows both the allowing rules and the observed flows.
- [ ] Accepting a finding requires a reason and an expiry, and the acceptance lapses when the expiry passes.
- [ ] No screen or API response contains a credential or an unredacted secret.
- [ ] No dashboard action can send a command to a device.
