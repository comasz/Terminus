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

### The settings map

The first source is a set of tables under `[environments]` in the settings file (see `settings.example.toml`):

- `names`: the environments in use. `unknown` is reserved for anything no source places, and cannot be listed or mapped to. Names are 1 to 32 characters: a lower-case letter, then lower-case letters, digits, `_` or `-`.
- `[[environments.subnets]]`: a CIDR prefix (IPv4 or IPv6, no host bits set) and an environment. An address or network takes the environment of the most specific mapped subnet that contains it. A `/0` is refused because it would hide every gap, and so is an IPv6 prefix in the IPv4-mapped range (write it as IPv4; a mapped address is looked up as the IPv4 address it carries). A network wider than every mapped subnet is `unknown` for a plain lookup; the model can also list every mapped subnet that overlaps a network, which is how a wide rule such as `10.0.0.0/8` is seen to reach several environments.
- `[[environments.vlans]]`: a VLAN number (1 to 4094) and an environment, optionally for one inventory device (VLAN numbers are local to a site or device). An entry for the device beats a global one.
- `[[environments.zones]]`: an exact zone name (case ignored; no patterns, those belong to zone-name inference) and an environment, optionally for one device.
- `[[environments.devices]]`: a whole device and an environment.
- `[[environments.pairs]]`: `source`, `destination` (environment names, `unknown`, or `*`) and `allowed`. A pair no rule names is allowed only inside one environment, and `unknown` is never allowed with anything. The most specific rule wins (two names beat one name, one beats `*`); at equal specificity `allowed = false` wins; if equally specific rules agree, the one listed first is reported. The defaults let `shared` talk to and be reached from every environment. Exceptions to the pairs are made through the approved-flow register only, never here.

The tables are validated as a whole at start-up and every problem is reported together: an unknown or reserved environment name, a subnet with host bits or mapped twice, a VLAN out of range, a zone or device mapped twice, a device that is not in the `[[devices]]` inventory, a rule that names an environment that is not declared (so removing `shared` from `names` means rewriting the default pairs too). Messages quote setting values escaped and cut short. Each lookup says which source and which entry placed the environment (for example `subnet 192.0.2.0/24`), so a finding can show its evidence. Nothing here touches a device or the network.

### NetBox

The second source is NetBox, switched on with `[environments.netbox]` (off by default; see `settings.example.toml`). Terminus reads two lists, prefixes and VLANs, and nothing else. A list of rules turns a NetBox **tag** or **tenant** (by its slug) into an environment, for example the tag `production` into `prod`.

- **Rules.** `[[environments.netbox.rules]]` has `kind` (`tag` or `tenant`), `slug` and `environment`. The environment must be declared in `names`; `unknown` is reserved. A prefix or VLAN is placed when its tags or tenant match rules for exactly one environment. Matching none leaves it unplaced; matching rules for two environments also leaves it unplaced, and is reported, because guessing which tag wins would hide a labelling mistake.
- **Prefixes.** An address or network takes the environment of the most specific NetBox prefix that contains it. A more specific prefix that is *not* placed hides a wider one that is: an untagged `/28` inside a tagged production `/24` is `unknown`, not `prod`, because a mislabelled small segment is what this audit looks for. The same prefix in several VRFs is placed only if all copies agree. A prefix that is not a network (host bits set), a `/0`, or an IPv4-mapped IPv6 prefix is skipped and reported.
- **VLANs.** NetBox VLANs belong to sites and groups, which Terminus cannot tie to a device, so a VLAN number is placed only when every NetBox VLAN with that number lands in the same environment. Numbers outside 1 to 4094 are skipped and reported. The settings map's per-device VLAN entries are more exact and win.
- **Malformed data.** An object with a missing or malformed prefix, VLAN number, tag or tenant is skipped and reported; it is never half read. A response that is not a page, a page larger than the page size asked for, more objects than `max_objects`, a list that ends before its count, or a response over `max_response_bytes` stops the whole read with an error: partial NetBox data is worse than none. The settings map still answers without NetBox.
- **Paging.** Terminus chooses every request itself (`limit` and `offset` on one of two fixed endpoints). It never follows a link the server sends, so a wrong or hostile NetBox cannot steer a request elsewhere.
- **Transport.** NetBox is an inventory system, not a device, so it is read by its own small module (`terminus.envmodel.netbox_http`) and not through the device gateway; `scripts/check_gateway.py` names that one file as a reviewed exception for `http.client` and for nothing else. It sends `GET` only, to `/api/ipam/prefixes/` and `/api/ipam/vlans/` with `limit` and `offset`, over HTTPS with the certificate chain and host name always verified (TLS 1.2 or later; with `ca_file_path` only that file is trusted). Redirects are never followed and no proxy is used, so the token goes only to the configured host; any status but 200, an answer that is not JSON, an encoded answer, a response past `max_response_bytes` or one that is cut short is an error. The whole request has one deadline (`timeout_seconds`). The token is read from the environment variable named by `token_env` when the fetcher is made and sent in one header (`Authorization: Token ...`, or `Bearer ...` for the newer `nbt_` tokens); it is never put in an error, a repr or a log line. Use a read-only token.
- **Evidence.** Each answer says `Source.NETBOX` and which prefix and which tag or tenant rule placed it. The report of a read counts what was read and placed and lists skipped or conflicting objects (at most 100, then a count), with NetBox text escaped and cut short.
- **Settings checked at start-up.** The address must be `https://` with a plain host (and optional port and path), no user name, password, query or fragment; `token_env` must name an environment variable starting with `TERMINUS_` (so a mistyped address cannot receive an unrelated secret); the limits are bounded; every problem is reported together.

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
