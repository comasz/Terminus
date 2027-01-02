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

### Zone names

The third and weakest source reads the words in a firewall zone's name. `[[environments.zone_patterns]]` has an `environment` and a list of `patterns`; none are set by default, so no zone is placed by its name until the operator says which words mean which environment (see `settings.example.toml`).

- **Words.** A name is cut into words: runs of ASCII letters, and runs of digits. Anything else separates words, including `-`, `_`, spaces and every non-ASCII character. `PROD-DMZ` is `prod dmz`, `dev2` is `dev 2`, and `preproduction` is one word, so it matches neither `pre` nor `prod`. Case is ignored.
- **Patterns.** A pattern is read the same way (up to 4 words, 64 printable ASCII characters) and matches when its words appear in the name's words, in order and next to each other. `pre-prod`, `pre prod` and `PRE_PROD` are the same pattern.
- **Most specific wins.** A match that lies inside a longer match is set aside: with `prod` for production and `pre-prod` for staging, the zone `PRE-PROD` is staging.
- **Conflicts are not guessed.** If the matches that are left point to two environments (`PROD-DEV`), the zone is not placed and the conflict is reported. The same words listed for two environments, an environment listed in two tables, an unknown or undeclared environment and malformed patterns are start-up errors, reported together with every other problem.
- **Limits.** A name longer than 256 characters is not read. Matching work is bounded by that length and the number of patterns.
- **Evidence.** The answer says `Source.ZONE_NAME` and the pattern as the operator wrote it.

### The combined model

`terminus.envmodel.model` puts the three sources together and answers with one `Resolution` per question, which names the source and the entry that placed it:

| Question | Order |
| --- | --- |
| address, network | settings map, then NetBox |
| VLAN on a device | settings map (the device's own entry, then a global one), then NetBox |
| zone on a device | settings map, then the zone's name |
| device | settings map only |

- **The settings map always wins**, even where NetBox is more specific: a mapped `10.0.0.0/8` places a NetBox `10.1.2.0/24` too. A wide rule's reach is shown by `overlapping`, which lists every placed network that overlaps it with the source of each; a NetBox prefix inside a mapped subnet is left out because the map overrides it there.
- **A device assignment is not applied to the zones on it.** One firewall carries zones of several environments, so only a zone's own mapping or its name may place a zone.
- **NetBox is read once**, when the model is built, never per question. If NetBox is enabled but cannot be read (no token, a refused connection, a malformed or oversize answer), the model is built without it and `notes` says why, so the run goes on with the settings map and zone names and the report shows that NetBox was missing. It never falls back to guessing. A bug in a fetcher (anything that is not a NetBox error) is not hidden.
- **Wrong settings stop start-up.** Problems in the settings map, the NetBox settings and the zone patterns are reported together, and NetBox is not contacted until all of them are fixed.
- **Gaps are listed.** `unplaced_networks`, `unplaced_vlans` and `unplaced_zones` take what the analysis found (each once, in a fixed order, names compared without regard to case) and return what no source places, for the "segment in no environment" finding. `zone_conflicts` lists the environments a zone's name pointed to when it was left unplaced because of a clash. `pair` is the settings map's decision for two environments.

## The approved-flow register

A version-controlled file kept by the operator. Each entry is an approved flow:

- source and destination (address, subnet, zone or environment),
- service (protocol and ports),
- owner, business reason, ticket or reference,
- approval date and expiry date.

Expired entries count as unapproved. Only people edit the register; Terminus reads it and reports against it.

### The register file

The register is a TOML file at `register_path` (default `register.local.toml`, git-ignored; keep the real one in your own reviewed repository; `register.example.toml` shows every kind of endpoint with reserved example values only). TOML is read by the standard library, so it needs no extra dependency and has none of YAML's implicit typing. A file starts with `version = 1` and holds one `[[entries]]` table per approved flow:

```toml
version = 1

[[entries]]
id = "reports-to-db"                  # unique, stable: lower-case letters, digits, . _ -
source = { environment = "dev" }
destination = { network = "192.0.2.0/24" }
services = [{ protocol = "tcp", ports = [5432, "8000-8010"] }]
owner = "Example Team"
reason = "Reporting reads the database."
reference = "TICKET-1"                # optional
approved = 2026-01-15                 # a TOML date, not a string
expires = 2027-01-15
```

- **Direction.** An entry approves traffic from `source` to `destination` only; the reply direction is not a second approval.
- **Endpoints.** A table with exactly one of `network` (an address, or a network with no host bits; never `/0`; IPv4-mapped IPv6 is written as IPv4), `environment` (a declared name, never `unknown`) or `zone` (an exact name, optionally with `device`, which must be in the `[[devices]]` inventory).
- **Services.** At least one of `protocol` = `tcp`, `udp`, `icmp` or `icmpv6`. TCP and UDP need `ports`: numbers 1 to 65535 and ranges written as `"8000-8010"`. ICMP has no ports. There is no "any": a register approves named services. Port lists are sorted and overlapping or touching ranges joined, so equal port sets compare equal.
- **Dates.** `approved` and `expires` are TOML dates, and `expires` must be after `approved`. An entry holds up to and including its expiry date.
- **Text.** `owner` (up to 100 characters), `reason` (500) and `reference` (200) are plain text without control characters or line breaks.
- **Strict.** A misspelt key, a duplicate id, an undeclared environment or an unknown device is a problem, never silently ignored. All problems of a file are reported together, quoted values are escaped and cut short, and no entry is half read. A missing, unreadable, non-UTF-8, non-regular or oversized (over 1 MiB) file, or one with more than 5000 entries, is an error, never an empty register, because "nothing is approved" would hide the mistake behind a flood of findings.

### Review of entries

`review_register(register, day, rules)` looks at every entry as of one day. The caller passes the day (take it from a UTC clock); nothing here reads one, so a report can be reproduced for any date. Rules come from `load_review_rules(settings)`, which checks the `[register]` settings and reports every bad value together.

| State | When | What it means |
| --- | --- | --- |
| `not_yet_approved` | `day` is before `approved` | Approves nothing yet. `starts_in_days` says how long. |
| `active` | from `approved` through `expires`, more than `warn_days` before the end | Approves its flows. |
| `expiring_soon` | `warn_days` or fewer days left, counting the expiry day itself (`days_left` is 0 on that day) | Still approves its flows; the owner should renew or let it lapse. |
| `expired` | after `expires` | Approves nothing: the flow counts as unapproved. `days_expired` is 1 the day after. |

Entries that hold are `holding`; later matching and findings use only those.

Separately from the state, an entry can carry **concerns**, each a sentence ready for a report. They never switch an entry off; the entry still holds until its expiry date, and the owner decides:

- `lifetime_too_long`: `expires` is more than `max_lifetime_days` after `approved`.
- `wide_network`: a network endpoint with a prefix shorter than `wide_ipv4_prefix_length` or `wide_ipv6_prefix_length`. Environment and zone endpoints are wide by design and are not flagged.
- `wide_ports`: one service covers more than `wide_port_count` ports.

Concerns are listed for expired and future entries as well, so that a renewal can be judged on the same terms. The settings are in `[register]` of the settings file (defaults: 30 warning days, 366 lifetime days, /16 and /48, 1000 ports).

### Matching flows to entries

`RegisterMatcher(review, model)` answers one question: which entries cover this flow? The question is a `FlowQuery`: a source and a destination (each a `Party`: a host or a network, a zone, a device, any of them optional) and one service. An observed flow is a query with two hosts and one port; a path a rule permits is a query with networks and port ranges, or with only a zone when the rule says "any" for the address. Matching reads no clock and no file, and touches no device or network.

- **The whole query must be covered.** A network is covered only when it equals or lies inside the entry's network, and every port range of the query must lie inside the ports the entry approves for that protocol (ranges of several services of one protocol add up; `icmp` is not `icmpv6`). The pieces of one query are never added up across several entries: two entries for two halves of a /24 do not approve the /24. Not covered is the safe answer, so every doubt resolves to it.
- **Direction matters.** An entry approves source to destination only.
- **Zones.** A zone endpoint matches a party with that zone name, compared without regard to case. With a device in the endpoint, the party must name that device too; a party that does not say which device it is on is not covered.
- **Environments.** An environment endpoint matches only when the environment model is certain that the party is in that environment: the whole network is inside a placed network and no part of it is placed elsewhere or is a NetBox prefix left unplaced (`EnvironmentModel.sole_environment`). A network that is only the sum of smaller networks of one environment is not certain either. If the party also names a device and a zone, the model's answer for the zone is used too; an address and a zone that point to different environments place the party nowhere. A zone placed by the model can stand in for an address no source places, but never for a network that is partly placed or spans environments.
- **IPv4-mapped IPv6** networks are read as the IPv4 networks they carry.
- **Only entries that hold approve.** The result lists the covering entries that hold (`holding`, in file order), and, apart from those, the ones that have `expired` and the ones `not_yet_approved`, so a finding can say "this was approved until 2026-03-01" instead of "no entry". A flow is `approved` when at least one entry that holds covers it. Concerns do not stop an entry from covering a flow.

A query with a TCP or UDP service and no ports, ports on an ICMP service, or a port outside 1-65535 is refused with `ValueError`, as is a network that is not valid text.

## The rule model

Whatever a device's configuration looks like, analysis reads one shape. A `Rule` (in `terminus.analysis`) has a `device`, the `policy` it sits in (an access list, a zone-pair policy, a rule base), a `name`, a `position` (1 is looked at first), an `action` (`permit` or `deny`), `sources` and `destinations` (address sets), `services`, `source_zones` and `destination_zones`, `enabled`, and `unmodelled`. A `RuleSet` holds the rules of any number of devices in one order (device, policy, position); a rule's key (device, policy, name) is unique, and so is its position within a policy. Devices compare without regard to case.

The values are checked when they are built and are immutable, sorted and merged into one form, so equal rules compare equal. The model is written to describe a rule as **wider, never narrower**, than it may be:

- **"Any" is said out loud.** Each address, zone and service set has `matches_any`. A set that matches nothing cannot be built, so an empty list is never read as "any".
- **What could not be resolved is kept.** An address object, FQDN, service or application name the extractor could not turn into networks or ports is stored as an `unresolved` name. A set holding one is not `bounded`, and the breadth check below calls it wide.
- **Negation is wide.** A negated address set ("everything except these") is never bounded.
- **Conditions the model cannot express** (a schedule, a user, a source port) are listed in `unmodelled`, and the rule is described without them.
- **A disabled rule permits nothing**, and neither does a deny. `Rule.permits` is "a permit that is switched on". An earlier rule in the same policy may still stop some of it; working that out is Batfish's job, not the model's.
- Networks are strict (no host bits), IPv4-mapped IPv6 is read as IPv4, and nested or adjacent networks are merged. A `/0` of one family is not "any". TCP and UDP with no ports mean every port and are written that way (1 to 65535 is folded into it); ICMP, ICMPv6 and IP protocols by number have no ports. Port ranges are sorted and merged, and ports of one protocol add up across the services of a set. Names are 1 to 255 printable characters, and no set holds more than 10,000 elements.

`ServiceSet.register_services()` gives the part of a service set the register can describe, as register services, ready for a flow query; `other_protocols` and `bounded` say what it could not describe.

### How broad a rule is

`assess_breadth(rule, rules)` states, for the thresholds in `[analysis]`, what a rule *matches*; it does not say whether that is a problem (the findings choose which rules to look at). `load_breadth_rules(settings)` checks the thresholds and raises `RuleError` listing every bad value.

- `wide_sources` / `wide_destinations`: the side is `any`, negated, holds an unresolved name, or has a network with a prefix shorter than `wide_ipv4_prefix_length` or `wide_ipv6_prefix_length` (exactly the limit is not wider).
- `unbounded_services`: the service is `any` or holds an unresolved name. The ports listed below then cover only what is resolved, and the rule may reach any port.
- `wide_ports`: the service is `any`, or the ports of one TCP or UDP service add up to more than `wide_port_count`.
- `high_risk_ports` and `management_ports`: the ports of those two lists that the rule reaches (`any` and all-ports reach every one).
- `reasons`: one plain sentence per wide part, in a fixed order.

## Configuration analysis with Batfish

[Batfish](https://github.com/batfish/batfish) runs as a separate service. Terminus loads each redacted snapshot into it through its Python client and asks it to:

- parse every device and report anything it could not understand (reported as a coverage gap, never silently ignored);
- list every filter, ACL and security rule with its match conditions and action;
- compute which flows each rule actually permits, including NAT and routing;
- find rules that can never match because earlier rules shadow them;
- answer reachability questions between environments.

Terminus never asks Batfish to do anything that touches a real network. Batfish only ever sees redacted configuration text.

### Loading a snapshot

`terminus.analysis` reaches Batfish only through the `BatfishService` Protocol, so analysis is tested with a fake service. One class, `PyBatfishService`, implements it with the Batfish Python client (`pybatfish`, an optional dependency installed with `terminus[batfish]` and imported only when a connection is first needed). The Protocol is small today (list the service's snapshots, load one, read how each file parsed, read what Batfish noticed, read one device's model, delete one) and grows with the questions the analysis asks.

`load_snapshot(service, store, snapshot_id, options)` is the only way a snapshot reaches the service:

- **Only redacted text, only from the store.** The function takes a snapshot id, not text. The store holds nothing but redacted configurations, and `verify` checks every file against its manifest first, so a damaged snapshot raises and nothing is sent. Only the `running-config` artefact of each device is uploaded, as `<device>.cfg`, and a snapshot with more text than `max_upload_bytes` is refused.
- **Snapshots are never replaced.** The Batfish snapshot has the same name as the stored one. If the service already has it, it is not uploaded again (`reused`), and the parse results are read as they stand.
- **A local, private hop.** The client is given the `[batfish]` settings and switches off proxies taken from the environment. A service on another machine needs `ssl = true`, and with TLS the certificate is always checked; the settings loader refuses anything else. The files are staged in a new owner-only temporary folder that is removed whatever happens. A failed upload also removes what it may have left in the service.
- **Failures never quote text.** A client or service failure is reported by its class name only, and an answer table that lacks an expected column is refused, never read as empty.

### Coverage gaps

Batfish is never trusted to have understood a file. The result lists every device Terminus uploaded, and every one is either fully parsed or named in `gaps` with a reason (one plain sentence, never a quoted line):

| Gap | Meaning |
| --- | --- |
| `not_collected` | The collection of the device failed in this snapshot, so nothing was analysed |
| `no_result` | Batfish gave no result, or more than one, for the device's file |
| `empty` | Batfish found the file empty |
| `failed` | Batfish could not parse it |
| `unrecognised_format` | Batfish could not tell what kind of configuration it is |
| `wrong_format` | Batfish read it as another platform than the one it was collected from |
| `partly_parsed` | Some lines were not understood (the count is given) |
| `not_modelled` | No device was built from the file |
| `unknown_status` | Batfish gave a parse status Terminus does not know, which is never a success |

The unrecognised lines themselves are kept as `issues` (file, line numbers, and the redacted line cut to 200 printable characters), for the dashboard's parse-coverage view. A snapshot is `fully_parsed` only when it has devices and no gaps.

PAN-OS is read differently. Collection stores the XML export, and Batfish reads only the `set` form of a PAN-OS configuration, so Batfish reports PAN-OS devices as `partly_parsed`. The gateway has no safe way to ask a PAN-OS device for the `set` form (the display format is changed with a `set` command, which the gateway never sends), so Terminus reads the rules of PAN-OS devices itself from the stored XML (see [PAN-OS rules](#pan-os-rules)). The coverage gap that Batfish reports for a PAN-OS device is therefore about Batfish's view only; it is still reported, not hidden, and findings must not treat it as a reason to skip the device.

### Extracting rules

`extract_snapshot(service, network, snapshot, devices)` turns Batfish's model of each device into `Rule` values (see [The rule model](#the-rule-model)). For each device the client asks for the vendor-independent model (`viModel`, one device at a time) and keeps only four parts of it as plain JSON: the filters (ACLs, firewall rules and zone-pair policies), the zones, the named address sets, and where filters are applied on interfaces. Everything else is dropped, and so is the explanatory text Batfish attaches to each match. An answer that is too large or too deeply nested, for another device, or of an unexpected shape is refused.

Each line of a filter is a match expression: a tree of "and", "or" and "not" over header-space matches (addresses, protocols, destination ports), references to named address sets and to other filters. The extractor reads that tree into alternatives, each a source, a destination and a service, and a line becomes one rule per alternative that differs in more than one of them (alternatives that differ in only one are joined when the union is exact). Rules keep the line's order as their position, and a line's text as its name (made unique within the policy, never quoted in a message). What is read:

| Platform | Where the rules come from |
| --- | --- |
| Cisco IOS, NX-OS | Each ACL, with the ACL's name as the policy. NX-OS adds an alternative for non-initial fragments to every line with a port (see below). |
| Cisco ASA | Each named ACL. The `access-group` is the interface's post-transformation incoming filter, which is how an ACL is found to be applied. |
| Junos | Each zone-pair policy (`from-zone` to `to-zone`), with the two zones as the rule's zones; the condition on the incoming interface that Batfish adds is the source zone and is dropped. Named address-book entries and sets are resolved. |
| PAN-OS | Not from Batfish: read from the stored XML by Terminus itself, see [PAN-OS rules](#pan-os-rules). |

Filters Batfish generates itself (their names start with `~`) are not policies, but are followed when a policy refers to them.

**Wider, never narrower.** Whatever cannot be said exactly is widened, and the rule lists what was left out in `unmodelled`:

- A condition on a source port, ICMP type or code, TCP flags, DSCP, ECN or packet length is left out. A protocol Terminus has no name for (or one not in its small table) is an unresolved service, never guessed.
- An address set that is undefined, has a wildcard mask with gaps, is IPv6 or is of a kind Terminus does not know is an unresolved name, and the rule counts as wide.
- Batfish answers `FalseExpr` for a condition it could not model, for example an address book entry that is a DNS name, and then treats the line as never matching. The real device does not, so the condition is dropped and noted; the line stays, as wide as the rest of it says. Dropping the line would hide a permit.
- "Permitted by another filter" is everything that filter's permit lines match, ignoring the deny lines before them. "Denied by another filter", an exclusion inside an address list and a "not" of anything but a plain address condition are read as true, and noted.
- More than 64 alternatives in one line are merged into one wider rule. A line that takes more than 50,000 steps to read becomes one as wide as it can be. A condition that cannot be read at all (an unexpected shape) does the same.

One reading is not wider: a condition that only non-initial fragments meet (fragment offset above 0) adds no flow, because such a packet has no port and continues a flow whose first packet was already judged. A line that is only that matches nothing as modelled and is named in the notes; an alternative that is only that is dropped.

**What is reported besides rules.** `Extraction.notes` holds plain sentences, never a quoted line of configuration. *Gaps* are things missing from the rules: a line with no action Terminus knows (`unreadable_line`), and a device whose model could not be read (`device_failed`, with the class name of the failure only). Information: a line that matches nothing as modelled (`never_matches`), a policy used for several zone pairs (`ambiguous_zones`), and **unbound policies** (`unbound_policy`): a filter that is applied to no interface, is no zone-pair policy and is reached from none that is. Its rules are still listed, since an ACL may be applied in a way Batfish does not model, and findings must say that such a rule is not known to be live. `Extraction.filters` lists where filters are applied, for the findings about interfaces and zones with no filter.

**Limits.** Batfish models IPv4 only, so IPv6 rules are not extracted (an IPv6 address in a line is an unresolved name). Rules are read as first-match lists; the model does not work out what an earlier rule stops, and the default action at the end of a policy is not extracted yet. Address translation and routing are not applied here.

### PAN-OS rules

`extract_panos(device, xml)` and `extract_panos_snapshot(store, snapshot_id, devices)` give the same result type as the Batfish extraction (`Extraction`: rules and notes), for devices whose platform is PAN-OS. They read the redacted XML of the stored `running-config` (the API answer `<response><result><config>` or a bare `<config>`) and send nothing to Batfish or to a device. The XML is read by a strict, bounded reader (`terminus.analysis.panos_xml`): a document type declaration is refused, so no entity can be declared, and depth, element count, document size and the length of one text value are limited. A document that cannot be read, a configuration with no virtual system, or a device that cannot be read from the store is a gap (`device_failed`, with the reason and never any text of the document), never an empty rule list.

For every virtual system the security rulebase is one policy (`<vsys> security rules`), in file order. What is read:

- **Rules.** `from` and `to` zones, `source` and `destination` (with `negate-source` and `negate-destination`), `service`, `action` and `disabled`. `allow` is a permit; `deny`, `drop` and the three `reset-*` actions are denies; any other action is a gap and the rule is left out (its position is still counted, so the others keep their place). A rule that is turned off is kept and permits nothing.
- **Addresses.** `ip-netmask` (an address with host bits, such as `192.0.2.77/24`, is the network that holds it), `ip-range`, and `ip-wildcard` when the mask has no gaps, IPv4 and IPv6 alike. Static address groups are followed to any depth; loops and repeats are harmless because each group is resolved from its own reach. A rule member that is not an object name but is written as an address, a network or a range is read as that. Objects of `shared` are visible everywhere and an object of the virtual system with the same name wins.
- **Services.** Objects with TCP or UDP ports and service groups. `service-http` (TCP 80 and 8080) and `service-https` (TCP 443) exist without being in the configuration, unless the configuration defines a service with that name. `any` is every protocol and port.
- **Zones** are the names on the rule, compared without regard to case by the rule model.

**Wider, never narrower.** Whatever cannot be said exactly widens the rule and is named:

- An FQDN object, a dynamic address group (members chosen by tags), an external list, a region, an undefined name, a value that is not what its element says, or a group that reaches no address at all is an *unresolved* name; the rule counts as wide. The same goes for a group or service expansion that reaches more than `MAX_EXPANSION` (100,000) names and for a set with more than 10,000 networks.
- `application-default` depends on the application, so it is an unresolved service, even next to real ports; a service object that is named `application-default` does not replace that. A service with another protocol (for example SCTP) is unresolved; a port list that cannot be read means every port.
- Conditions that are not applied are listed in the rule's `unmodelled`: the applications (up to five names are shown), the user, the URL category, HIP profiles, a schedule, a source port, and a rule type of `interzone` or `intrazone`.
- A negated `any` is read as `any`. A missing source, destination, service or zone on a rule is read as `any`, and the rule says so.

**Not read, and said so where Terminus can see it.** Rules pushed from Panorama (`pre-rulebase`, `post-rulebase` or `device-group` in the file) are a gap note. NAT, the default rules PAN-OS applies after the rulebase (`intrazone-default` allows and `interzone-default` denies, unless the configuration overrides them), profiles and security profiles are not read, and nor is the mapping of interfaces to zones. `Extraction.filters` and `Extraction.unbound` are empty for PAN-OS. Batfish's coverage report for a PAN-OS device (above) still says `partly_parsed`.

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

Environment rules, allowed environment pairs, high-risk service lists, breadth thresholds, unused-rule periods, severity weights, the register's location and the address of the Batfish service (`[batfish]`) all live in a settings file with documented defaults.

## Acceptance checklist

- [ ] With a hand-written synthetic snapshot for each vendor, every rule is extracted and the permitted flows match a hand-worked expectation.
- [ ] A permit rule with no register entry is flagged as unapproved; an expired register entry is treated as missing.
- [ ] Each over-permissive condition in this document is triggered by a synthetic rule and reported with a suggested tighter rule.
- [ ] A zone or interface with no filter, and a segment in no environment, are both reported.
- [ ] A dev-to-prod path allowed by configuration is reported as possible, and a synthetic dev-to-prod flow record is reported as observed.
- [ ] Observed traffic that the configuration says is impossible is reported separately.
- [ ] Nothing in analysis connects to a device or sends network traffic.
