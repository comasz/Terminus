# Analysis specification

> Part of Terminus, licensed under Apache-2.0. Analysis works only on collected evidence. [SAFETY.md](../SAFETY.md) overrides this document.

## Purpose

Analysis turns configuration snapshots and traffic records into findings in four families: unapproved allowlisting, over-permissive allowlisting, missing allowlisting controls, and cross-environment connections. Every finding carries its evidence.

## The environment model

Every address, subnet, VLAN and firewall zone is assigned to one environment, such as `prod`, `staging`, `dev`, `shared` or `external`. Three sources, in order of precedence:

1. **Settings file.** Explicit mappings of subnets, VLANs, zones and devices to environments. Always wins.
2. **NetBox.** Prefixes, VLANs and their tags or tenants, read with a read-only API token. A configurable rule turns tags into environments.
3. **Firewall zone names.** Zones whose names match configurable patterns (for example `PROD`, `DEV`, `DMZ`) are assigned to the matching environment.

Anything that matches none is `unknown`, which is itself reported, because an unmapped segment is a gap in boundary control. The settings file also says which environment pairs may talk (for example `shared` to everything, `dev` never to `prod`), with exceptions only through the approved-flow register.

## The approved-flow register

A version-controlled file kept by the operator. Each entry is an approved flow:

- source and destination (address, subnet, zone or environment),
- service (protocol and ports),
- owner, business reason, ticket or reference,
- approval date and expiry date.

Expired entries count as unapproved. Only people edit the register; Terminus reads it and reports against it.

## Configuration analysis with Batfish

[Batfish](https://github.com/batfish/batfish) runs as a separate service. Terminus loads each redacted snapshot into it through its Python client and asks it to:

- parse every device and report anything it could not understand (reported as a coverage gap, never silently ignored);
- list every filter, ACL and security rule with its match conditions and action;
- compute which flows each rule actually permits, including NAT and routing;
- find rules that can never match because earlier rules shadow them;
- answer reachability questions between environments.

Terminus never asks Batfish to do anything that touches a real network. Batfish only ever sees redacted configuration text.

## The four finding families

**1. Unapproved allowlisting.**
- A permit rule, or part of one, allows flows that no current register entry covers.
- A register entry has expired but the rule that implements it still exists.
- New since the last snapshot: a permit rule appeared without a matching register entry.

**2. Over-permissive allowlisting.**
- Source or destination is `any`, `0.0.0.0/0` or `::/0`, or wider than a configurable prefix length.
- Service is `any`, or a port range wider than a configurable size.
- Management and high-risk services (SSH, RDP, Telnet, SMB, database ports, device management) are permitted from broad sources.
- The rule permits much more than the register entry it implements: the gap is shown, with a suggested tighter rule.
- Shadowed, duplicate or redundant rules, and rules never seen in firewall traffic logs over a configurable period.

**3. Missing allowlisting controls.**
- An interface, zone or VLAN with no inbound filter, or with a default-permit policy.
- No egress filtering from sensitive environments.
- Zone pairs with an implicit or explicit permit-all.
- Segments in the `unknown` environment, and devices Batfish could not fully parse.

**4. Cross-environment connections.**
- *Possible:* paths the configuration permits between environment pairs that the settings say should not talk, without a register entry.
- *Observed:* flows in NetFlow/IPFIX, firewall logs or Zeek connection logs between such pairs, with volume, first and last seen, and the rule that permitted them where a firewall log names it.
- Observed traffic that the configuration analysis says should be impossible is flagged separately, because it means the model is incomplete or a path is missing from the snapshot.

## Findings

Each finding has a family, a severity from configurable weights, a plain-language explanation, the evidence (device, rule, snapshot, matching flows), the related register entry if any, and a state (open, accepted with reason and expiry, fixed). Findings are recalculated for each snapshot and each traffic window, and their history is kept.

## Settings

Environment rules, allowed environment pairs, high-risk service lists, breadth thresholds, unused-rule periods, severity weights and the register's location all live in a settings file with documented defaults.

## Acceptance checklist

- [ ] With a hand-written synthetic snapshot for each vendor, every rule is extracted and the permitted flows match a hand-worked expectation.
- [ ] A permit rule with no register entry is flagged as unapproved; an expired register entry is treated as missing.
- [ ] Each over-permissive condition in this document is triggered by a synthetic rule and reported with a suggested tighter rule.
- [ ] A zone or interface with no filter, and a segment in no environment, are both reported.
- [ ] A dev-to-prod path allowed by configuration is reported as possible, and a synthetic dev-to-prod flow record is reported as observed.
- [ ] Observed traffic that the configuration says is impossible is reported separately.
- [ ] Nothing in analysis connects to a device or sends network traffic.
