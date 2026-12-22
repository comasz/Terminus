# Collection specification

> Part of Terminus, licensed under Apache-2.0. Read access only. [SAFETY.md](../SAFETY.md) overrides this document.

## Purpose

Collection gathers the two kinds of evidence Terminus analyses: device configurations, pulled with read-only access, and records of real traffic. It never changes a device and never sends traffic into the audited network.

## The device gateway

The only code that talks to network devices.

**Inventory.** A list of devices from settings (and later NetBox): name, vendor and platform, management address, connection method, and the name of the credential to use. Credentials themselves come from the environment or a secrets store, looked up by name at connection time.

The inventory is the `[[devices]]` list in the settings file, one table per device with `name`, `vendor` (`panos`, `asa`, `ios`, `nxos` or `junos`), `address`, and optionally `method`, `port` and `credential`. An empty `method` means the platform's usual one (the XML API for PAN-OS, SSH for the rest), and a platform can be read only that way; an empty `port` (0) means 443 for the API and 22 for SSH; an empty `credential` means the device name. `load_inventory` validates the whole list before anything connects, reports every problem together, and refuses the inventory if any device is wrong:
- names are 1 to 64 letters, digits, `.`, `_` or `-` and unique whatever the case, because they appear in audit records and snapshots;
- the address must be a plain host name or IP address, and the port a valid TCP port;
- the credential name must be one the credential loader accepts, and two names that would read the same environment variables (`fw-edge` and `FW_EDGE`) are refused;
- two devices may not share one address and port, because the gateway allows one open session per device name, and two names for one management endpoint would let two sessions run against it at once;
- the platform's allowlist must not be empty.

The same check looks at the gateway tables and reports what could never work: an allowlist entry the hard rules would always refuse (a configuration command, a probe, anything that is not a `show` read), a session-setup entry that is not a read-only pager form, and a platform name no one supports. These entries are harmless, since the policy refuses them anyway, but they would otherwise fail silently at run time. The transport for a device is built by one function in the gateway package. It reads the credential from the environment (the password variables for an SSH device, the API key for a PAN-OS device, never the other kind), hands the transport the command policy, and sends nothing until a session connects.

**Start-up.** `start_gateway(settings)` is the one place that wires the gateway together. It runs the inventory and gateway-table validation above, builds the command policy from the allowlists, and opens the audit log. It then proves the audit log can be appended to (creating it with owner-only permissions if it does not exist, and writing nothing), and refuses to start if it cannot: a command that cannot be recorded is not sent. It sends nothing and reads no credential. The runtime it returns opens a session by inventory name; the credential is read, and the transport built, only then, and an unknown name fails before any credential is read. A device object that is not the inventory's own entry for that name gets no transport.

**Connection methods.**

| Platform | Method | Read operations allowed |
| --- | --- | --- |
| Palo Alto PAN-OS | XML API with an API key for a read-only admin role | Configuration *show* and *export* of the running configuration (zones and rules are read from it); operational *show* of interfaces, routes and system information |
| Cisco ASA | SSH | `show running-config`, `show access-list`, `show nameif`, `show route`, `show version` |
| Cisco IOS / IOS-XE | SSH | `show running-config`, `show ip access-lists`, `show ip interface brief`, `show ip route`, `show version` |
| Cisco NX-OS | SSH | `show running-config`, `show ip access-lists`, `show interface brief`, `show ip route vrf all`, `show version` |
| Juniper SRX / Junos | SSH (or NETCONF read-only RPCs) | `show configuration \| display set`, `show security zones`, `show route`, `show version` |

The table above is the starting allowlist. It lives in a settings file, but the gateway also applies hard rules that settings cannot override.

**Hard refusal rules.** Regardless of the allowlist, the gateway refuses any command or call that:
- enters configuration, edit or exec escalation mode (`configure`, `conf t`, `edit`, `enable`, `request`, and the PAN-OS API's `set`, `edit`, `delete`, `move`, `rename`, `commit` actions);
- saves, commits, writes, copies, deletes, reloads, clears, debugs or tests anything;
- sends traffic, opens a connection to another host or captures packets: `ping`, `traceroute`, `telnet`, `ssh`, `ftp`, `tftp`, `scp`, `sftp`, name lookups such as `nslookup`, and `monitor`, `capture`, `packet-tracer` and `ethanalyzer`. Terminus never probes, so these are refused with their own reason in the audit log. Only the command word is matched, so a read such as `show running-config ssh` is not caught by accident;
- is not one of the read shapes. A command for a CLI platform must start with `show`, and a PAN-OS request must be `config show` or `config get`, `export configuration` or `op show ...`. A list of forbidden words can always miss one, and CLIs accept abbreviations (`pi`, `tel`) and treat a bare address as a request to connect, so this rule refuses by default instead of by name;
- contains command chaining, pipes to anything other than the documented display filters, or shell escapes;
- contains any character other than printable ASCII. Unicode line breaks and spaces would otherwise let a command be judged as one line and read by a device as two.

**Session behaviour.** Disable paging with the read-only form the platform offers (`terminal pager 0`, `terminal length 0`, `set cli screen-length 0`) as a separately allowlisted session-setup command. Timeouts, retries and per-device rate limits come from settings. One session per device at a time.

**Audit log.** Append-only. One record per command or API call: device, command, time, duration, outcome (sent, refused, failed). Never the credential, never the output.

**SSH transport.** SSH uses Paramiko, driving a plain interactive shell. Netmiko and Scrapli are not used: their platform drivers send their own commands (`enable`, pager and terminal-width settings, `exit`) outside the allowlist and the audit log, and the gateway needs every byte on the wire to be a command it approved. The transport therefore opens the shell with no commands of its own, writes only an approved command and a newline, and re-checks every command against the policy itself, so calling it directly cannot bypass the allowlist. It also:
- verifies the device host key against an OpenSSH `known_hosts` file the operator maintains (`[gateway.ssh] known_hosts_path`). Unknown or changed keys are rejected, a missing file is an error, the SSH agent and default key files are never used, and no setting turns this off;
- refuses a session that opens in configuration mode (for example `host(config)#` or a Junos `user@host#` prompt);
- ends the session on a pager prompt, a prompt that does not return, output beyond `max_output_bytes`, or a closed channel, and never sends a key to a pager;
- reports a device error line (such as `% Invalid input`) as a failed command instead of returning it as configuration text.

**PAN-OS API transport.** PAN-OS is read through its XML API over HTTPS, using the Python standard library (`http.client`), so it adds no dependency. The API key comes from the credential store (`TERMINUS_CRED_<NAME>_API_KEY`) and is sent in the `X-PAN-KEY` header, never in the URL, so it cannot appear in a log line or an error. The transport re-checks every command against the policy itself and turns it into a request only if it has one of three shapes:

| Command | Request |
| --- | --- |
| `config show <xpath>` or `config get <xpath>` | `type=config` with `action=show` or `action=get` |
| `export configuration` | `type=export&category=configuration` |
| `op show <words>` | `type=op` with the words as one chain of nested elements under `<show>` |

The xpath must be a plain element path that starts at `/config`, with `[@name='...']` predicates and no spaces; the words of an operational command are fixed element names (`op show interface all` becomes `<show><interface>all</interface></show>`). The command text is never passed through as query or XML text, so it cannot add a parameter, an action or a second element. Anything else is refused even if an allowlist entry matches it: `op ping`, `export certificate` and `export device-state` are examples. The command policy refuses them first, as it holds to the same three shapes, and the mapper refuses them again on its own. Before sending, the encoded query is parsed back and must be exactly one of those shapes in canonical form, with no repeated or extra parameter. Requests are always `GET`. The transport also:
- verifies the certificate chain and the host name on every connection, against the operating system's trust store or, when `[gateway.panos_api] ca_file_path` is set, only against that PEM file. No setting turns verification off, plain HTTP is never used, redirects are never followed and environment proxy settings are ignored;
- reads the response against the command timeout and the `max_output_bytes` limit, and rejects a body that ends before its declared length, a response that is not complete and well-formed XML, and any document type declaration;
- accepts a response only if its HTTP status is 200 and it reports `status="success"` (or, for an export, is the `<config>` document itself). A device error is reported by its numeric code only, never by its message;
- sends nothing when `connect` is called. Every request is a command in the audit log, so an unreachable device, a rejected certificate or a rejected key is recorded as a failed command.

The text it returns is the device's raw response. Redaction is the next step in collection.

**Python libraries.** SSH through Paramiko; PAN-OS through plain HTTPS calls to its XML API (standard library only); NETCONF through ncclient. All of them are imported only inside the gateway package, enforced by a lint rule and a test. Paramiko is LGPL-2.1, so it stays an unmodified, separately installed dependency and is listed in NOTICE.

## Redaction

Applied to every configuration immediately after collection, before it is stored or analysed.

- Per-vendor rules for password hashes, enable secrets, local user passwords, pre-shared keys, SNMP communities and v3 auth keys, RADIUS and TACACS keys, certificates and private keys, API keys, and BGP and OSPF authentication keys.
- Each secret is replaced with a stable placeholder that keeps the config parseable by Batfish (for example `<redacted:snmp-community:1>`), so analysis still works. Within one configuration the same secret always gets the same placeholder, numbered per kind in order of first appearance, so a reused community stays visibly the same without its value being kept.
- A redaction report counts what was replaced, per type, without the values.
- Tests use hand-written synthetic configs for each vendor that contain fake secrets, and prove none survive.

**The engine.** `ConfigRedactor.redact(vendor, text)` is the only way raw configuration text becomes something that may be stored, indexed or displayed. It returns a `RedactedConfig` (text plus report) or refuses; it never returns partly redacted text. The snapshot store takes only a `RedactedConfig`, which cannot be built by hand. It:
- refuses input that is not text, contains NUL characters or is larger than `[redaction] max_config_bytes`, and refuses a vendor that has no redaction rules, so a new platform is never passed through unredacted;
- replaces every PEM block (`-----BEGIN ...-----` to the matching `-----END ...-----`, armour included) with one placeholder for every vendor, before the vendor rules run. A block that cannot be parsed (never closed, closed with a different label, odd label) refuses the whole configuration, because what follows an unclosed header is exactly what must not be kept;
- runs the vendor's redactor and then checks the result itself, without trusting the rules: no secret that was replaced may still appear in the output (a copy in a place the rules forgot refuses the configuration), and no key or certificate armour in any spelling may remain. Secrets shorter than `leftover_check_whole_word_below` characters are looked for as whole words, so a short community such as `ro` does not match inside `protocol`. A secret that is also an ordinary configuration word (a community string `community`) is refused, not mangled;
- refuses the whole configuration if a vendor redactor raises, returns anything but text, or hands the engine an empty secret. The refusal carries a fixed reason and at most a line number, a secret kind or an exception class name, never configuration text, and the original exception is not attached to it.

**Line-based vendors** (Cisco ASA, IOS and NX-OS, Junos set format) build on `LineRedactor`, which makes the parsing fail closed:
- lines end only at `\n`, `\r\n` or `\r`; a line with any other control character (vertical tab, form feed, escape, DEL, C1 controls, Unicode line and paragraph separators) is never given to the rules, because a secret could hide behind a break their patterns do not see;
- a line longer than `max_line_length` is not parsed either;
- a rule raises `UnparsableLine` when it recognises a secret-bearing line but cannot isolate the secret. With `on_unparsable = "drop"` (the default) the line is removed and its number listed in the report; with `"refuse"` the configuration is refused. The line is never kept;
- each vendor supplies a pattern of secret-bearing words (`password`, `secret`, `community`, ...). A line that matches it, after placeholders are removed, and on which no rule replaced anything is treated as unparsable. A new or unusual secret syntax is therefore dropped instead of stored.

Redaction output is deterministic, and redacting already redacted text changes nothing. Rules exist for Cisco ASA, IOS (and IOS XE), NX-OS, Junos (set format) and PAN-OS (XML). A vendor with no registered rules is refused.

**Cisco ASA, IOS and NX-OS.** One rule table serves the three platforms (`terminus.redact.cisco`); a few rules are limited to the platforms that use them, such as the ASA `snmp-server host ... community` form. It replaces the value and keeps the rest of the line, including the encryption type code (`0`, `5`, `7`, `8`, `9`, `3`, `6`), so a line with a type 5 hash still has its type and gets a placeholder where the hash was. It covers:
- `enable` passwords and secrets, `username ... password|secret`, ASA `passwd`, line and block `password` and `secret` lines, VTP and other `... password <value>` lines (the value is taken to the end of the line, because passwords may contain spaces);
- SNMP communities (`snmp-server community`, `snmp-server host` in the IOS, NX-OS and ASA forms, `community-map`) and SNMPv3 `auth` and `priv` keys;
- RADIUS and TACACS+ keys (`radius-server key`, `radius-server host ... key`, `server-private ... key`, a `key` line inside a `radius server`, `tacacs server` or `aaa-server` block, `server-key`, NX-OS quoted keys), LDAP login passwords and ASA `radius-common-pw`;
- pre-shared keys (`crypto isakmp key`, `pre-shared-key` in keyrings, IKEv1 and IKEv2 profiles and ASA tunnel groups, `failover key`), NTP authentication keys, NHRP and wireless keys;
- routing and first-hop authentication: BGP neighbour passwords, OSPF and IS-IS keys, EIGRP and RIP keys on ASA, OSPFv3 IPsec keys, `key-string` in key chains, HSRP, VRRP and GLBP authentication;
- certificates stored as hex under `crypto pki certificate chain` or `crypto ca certificate chain`, which the PEM pass does not see. The hex of each certificate becomes one placeholder line between the unchanged `certificate ...` and `quit` lines. A certificate that does not have exactly that shape (no data, no `quit`, a line that is not hex, hex data that no header introduces) refuses the configuration.

The Cisco rules are strict on purpose:
- A rule must match the whole line. A secret-bearing line with an option the rule does not know matches nothing and is treated as unparsable, instead of being half-redacted.
- After the rules ran, every word that introduces a secret (`password`, `secret`, `key`, `key-string`, `community` on SNMP lines, `pre-shared-key`, `authentication-key`, `message-digest-key`, and similar) still on the line must be followed by a placeholder or by nothing, and a line that mentions IPsec `spi` values must have been matched by a rule. This runs on every line, whether or not a rule matched, so a second secret on a replaced line is caught and the line is dropped (or the configuration refused).
- Only free text (`description`, `remark`, `banner`, SNMP contact and location), definitions that carry names (`access-list`, `route-map`, `object-group`, and similar) and a short list of exact shapes that use the same words without a secret (`key chain NAME`, `tunnel key 100`, `ssh key rsa 2048`, `ntp server ... key 1`, `password strength-check`) are passed through. Anything else that contains one of the words and cannot be resolved is dropped and listed in the report, so the operator learns that a line was lost.
- Free text is not inspected. A secret typed into a description or a banner is kept, so do not put one there.
- `key 1` is a key identifier inside a `key chain` and a RADIUS key anywhere else. The rules remember the last unindented line, and forget it when that line was not parsed.
- A quoted NX-OS value is replaced with its quotes; an unterminated quote makes the line unparsable.
- A short secret that is also an ordinary word elsewhere in the configuration (a community `public`, or a one-digit key) makes the engine refuse the configuration rather than leave a copy.

**Junos (set format).** The rules in `terminus.redact.junos` read the output of `show configuration | display set`, where every line is a path of words ending in a value. A line is split into words the way Junos splits it (whitespace, double-quoted strings, backslash escapes) and the value is replaced inside its quotes, so `encrypted-password "<redacted:user-password:1>"` keeps its shape. A rule fits the end of the line, so statements inside `groups`, `logical-systems` and `routing-instances` are found too. It covers:
- the word after `encrypted-password`, `plain-text-password-value`, `password`, `secret`, `passphrase`, `authentication-key`, `hello-authentication-key`, `privacy-key`, `simple-password`, `chap-secret`, `local-password` and any other word that ends in `-password` or `-secret`: login and root passwords, RADIUS and TACACS+ secrets, outbound-SSH secrets, BGP, OSPF, IS-IS, RIP, LDP, RSVP and VRRP keys, SNMPv3 keys, key-chain secrets, `authentication md5 <id> key`;
- `pre-shared-key`, `ascii-text` and `hexadecimal` values (IKE, manual IPsec) and MACsec `cak` and `ckn`, NTP `authentication-key <id> value`, licence keys, and the value of `security certificates local <name>`;
- SNMP community names after `snmp community` and `snmp trap-group` (the trap group name is sent as the community) and `community-name` in SNMPv3;
- public SSH keys after `ssh-rsa`, `ssh-ecdsa`, `ssh-ed25519` and similar (not secret, but they name who may log in);
- the password in any URL (`scp://user:password@host/path`, as used by `archive-sites`) wherever it stands; it must be percent-encoded as URLs require;
- `set`, `deactivate`, `activate`, `protect`, `unprotect` and `annotate` lines alike, so `deactivate snmp community NAME` is covered.

The Junos rules are strict on purpose:
- After the rules ran, every word that introduces a secret (the words above, `key`, and `community` on SNMP lines) still on the line must be followed by a placeholder, by nothing, or by another such word (a chain such as the IKE key keyword followed by `ascii-text`). Anything else is an unrecognised secret-bearing line and is dropped (or the configuration is refused). This check runs on every line, with or without a match. Only a few exact shapes that use the same words without a secret are passed: `password minimum-length 12` and the other login password options, `ntp authentication-key 1 type md5`, `ntp server ... key 1`, and `key 1 start-time ...` in a key chain.
- Only a known keyword may follow an SNMP community or trap group name, so a stray value after the name makes the line unparsable.
- A quoted value that runs over several lines (licence keys, long messages) cannot be followed safely: every line of it is dropped and listed, the last one included.
- Only set-format statements are accepted. A line in the braces format, a prompt or any other text is unparsable, so a configuration collected in the wrong format is dropped line by line (and listed) or refused, never stored. Blank lines, `#` comments that contain no secret word and the `{master:0}` state line pass.
- A user, group or policy that is named like a secret word (`set system login user secret ...`) makes its lines unparsable; they are dropped and listed.
- Free text (`description`, login `message`, `full-name`, `annotate` comments) is not inspected: do not put a secret there. Public SSH host keys under `ssh-known-hosts` are public and are kept.

**PAN-OS (XML).** The PAN-OS API returns the configuration as XML (`<response>` around `<config>`, or a bare `<config>` from `export configuration`), so the rules in `terminus.redact.panos` work on elements, not lines. The document is read once with a streaming parser that reports where every element starts and ends. Secret values are cut out of the original text at those places and replaced, and everything else is kept byte for byte: no tree is rebuilt, so formatting, attributes and element order are unchanged. Placeholders have the form `[redacted:kind:n]`, without angle brackets, because they are element text. One document is redacted per call; a collector that fetches several answers redacts each separately.

What is replaced is decided from the element name:
- leaves, and everything below containers, whose name ends in `password`, `passwd`, `pwd`, `passphrase`, `secret`, `psk` or `phash`: admin and local-user hashes, LDAP bind passwords, RADIUS and TACACS+ secrets, SNMPv3 `authpwd` and `privpwd`, proxy and mail passwords, routing authentication secrets, SAML client secrets;
- leaves whose name ends in `key` or `token`: pre-shared keys, MD5 keys for routing protocols and NTP, API keys, private keys, and public SSH keys (not secret, but they name who may log in), plus everything below a `pre-shared-key` element;
- SNMP community strings (`snmp-community-string`, and `community` anywhere under an `snmp` element);
- PEM blocks anywhere, by the shared pass that runs first.

The rules are strict on purpose:
- An element whose name suggests a secret but is not one of the shapes above is dropped with everything inside it and listed in the report by input line number (or the configuration is refused, with `on_unparsable = "refuse"`). That covers names containing `password`, `secret`, `phash`, `psk`, `credential`, `token` or `pre-shared`, leaves with `key` as a word in the name (`key-index`) or ending in `keys`, and a `community` leaf outside SNMP. Exact exceptions pass: `password-profile`, `key-id` (a key number), and the settings containers `password-complexity`, `password-profiles` and `password-change`. A BGP `community` container is kept.
- XML comments are dropped and listed, because a comment could hold anything. Free text (`description`, banners, tags, anything else not named above) is kept: do not put a secret there.
- The configuration is refused when it is not one well-formed XML document, has a document type declaration (the way entity-expansion attacks are built), has a processing instruction, has text mixed in between child elements, nests more than 256 levels, or carries an attribute named like a secret (`password`, `key`, `community`, ...), because a value inside a start tag cannot be replaced safely.
- Names are compared in lower case and without a namespace prefix. Entries are identified by their `name` attribute, which is never inspected, so a secret used as an entry name is kept.
- After the edit the output is parsed again and must contain nothing the rules would still replace or drop. On top of the engine's own leftover check, a replaced value must not appear in any XML-escaped spelling (`&amp;`, `&quot;`, `&lt;`) either. A short value that is also an ordinary word elsewhere (a password `yes`) makes the engine refuse the configuration.
- A value is replaced whole, whatever its spelling: character references, CDATA sections and comments inside it all go, so the same secret written two ways gets the same placeholder.

## Config snapshots

Each successful collection produces a snapshot: the redacted configs for all devices at one time, plus metadata (device, platform, time, hash). Snapshots are the input to analysis. Differences between snapshots are kept, so a newly opened rule can be traced to the day it appeared.

**The snapshot store.** Snapshots live under `[collection] snapshot_dir` (default `data/snapshots`, git-ignored), one directory per collection, named by its UTC time to the second (`20261217T020005Z`):

```
<snapshot_dir>/<id>/manifest.json
<snapshot_dir>/<id>/devices/<device>/<artefact>.txt
```

The manifest holds the format version, the id and time, and for each stored configuration its device, platform, artefact name (for example `running-config`), size, line count, SHA-256 and redaction report (replacement counts and dropped line numbers, never values), plus the devices whose collection failed, each with an error class name and no text. It holds no configuration text.

- **Only redacted text.** The store accepts `RedactedConfig` values from the redaction engine and nothing else, and checks that each was redacted for the platform it is filed under. There is no way to hand it a raw string.
- **Append-only.** A snapshot is written under a temporary name, flushed, and renamed into place, so a reader never sees a half-written snapshot, and a failed write leaves nothing behind. A snapshot is never replaced: a second one for the same second is refused. A snapshot needs at least one configuration.
- **Plain names.** Device names follow the inventory rule, artefact names are lower-case letters, digits, `.`, `_` and `-` (up to 64), and two spellings of one device name that differ only in case are refused, so no name can leave its folder or collide on a case-insensitive file system. Devices sit under `devices/` so that a device can never clash with the manifest.
- **Owner-only files.** Folders are created with mode 0700 and files with 0600.
- **Checked on read.** Reading a snapshot validates the manifest field by field (a wrong shape, an unknown format, an id or time that does not match the folder, a malformed hash, or a repeated entry is corruption), refuses links and anything that is not a plain directory or file, never opens a pipe, never reads more than the manifest claims, and compares the size and SHA-256 of each file with the manifest. `verify` also fails if the snapshot holds a file the manifest does not list. A damaged snapshot is reported, not repaired, and errors never quote configuration text.

**Collecting the devices.** `terminus.collect.collector.Collector(runtime, store, environ).run()` takes the started gateway (see start-up above) and visits every device of the inventory in name order. For each device it opens an audited gateway session, sends the one read command named for its platform in `[collection.config_commands]`, hands the answer to the redaction engine and keeps only the resulting `RedactedConfig`. The configurations of one run are written as one snapshot under the artefact name `running-config`. Raw text lives in one local variable of one function: it is not stored, logged or put into an error.

| Platform | Default command |
| --- | --- |
| PAN-OS | `export configuration` |
| ASA, IOS, NX-OS | `show running-config` |
| Junos | `show configuration \| display set` |

- **Checked before anything is sent.** Every platform in use needs a command that the gateway would send (it is on that platform's allowlist and passes the refusal rules); a missing command, a command the gateway would refuse, or a platform name that does not exist stops the collector with every problem listed. Junos must be asked for the `display set` form, which is the one the redaction rules read.
- **One failing device does not stop the run.** A device that cannot be reached, a command that is refused or fails, an empty answer, or a configuration the redaction engine refuses is recorded in the snapshot as a failed collection with an error class name and no text, and the next device is collected. Nothing of that device is stored.
- **Nothing to store, no snapshot.** If no device could be collected, no snapshot is written (a snapshot needs at least one configuration); the result still lists every failure and the audit log holds every action.
- **No new way to a device.** The collector sends nothing itself and imports no device client; every command goes through a gateway session, which applies the policy, the rate limit and the audit log.

**Comparing two snapshots.** `terminus.collect.diff.compare(store, old_id, new_id)` lists every device and artefact of both snapshots, sorted by name, as one of:
- `added` (only in the newer snapshot), `removed` (only in the older one), `changed` (in both, text differs), `unchanged`;
- `unknown`: in one snapshot only, and the device is listed among the failed collections of the other. A pull that failed is not a deleted configuration, and is not a new one either, so it is never reported as removed or added.

A changed configuration comes with exact counts of added and removed lines and a unified diff (headers name `<snapshot id>/<device>/<artefact>`; context lines are taken from the newer text). The diff text is cut at `[collection] diff_max_lines` lines (default 2000) and flagged as cut; the counts stay exact. `[collection] diff_context_lines` (default 3) sets the context around each change. Notes:
- Placeholders are numbered per configuration, so one new secret near the top would renumber every later placeholder. They are therefore compared by kind with the number dropped: `<redacted:snmp-community:2>` equals `<redacted:snmp-community:5>`. The price is that a secret that was rotated cannot be seen, since no value is stored; a change in *which* kind of secret stands on a line, or a line moving, is still a change.
- The two ends of a line (LF, CRLF, CR) are not a difference.
- A device filed under another platform in the newer snapshot is `changed` and flagged `vendor_changed`, even when the text is the same.
- Device names are matched without regard to case. Files are read through the store, so a damaged snapshot stops the comparison with an error and never gives a diff.

**Pruning.** `SnapshotStore.prune(now, keep_days)` deletes the snapshots taken more than `[retention] snapshot_days` days (default 365, at least 1) before `now` and returns the ids it removed, the number of stale temporary folders removed, and the names it could not delete.
- The age comes from the id in the folder name, so a damaged snapshot can be pruned like any other.
- The newest snapshot, and the newest one that can be read, are never deleted, however old, so analysis always has input. A snapshot dated in the future is kept.
- A snapshot is renamed to a hidden `.<id>.<random>.pruning` folder and then deleted, so a reader sees a snapshot whole or not at all. A crash between the two leaves a hidden folder that the next prune removes.
- A temporary folder left by a killed save (`.<id>.<random>.tmp`) or a killed prune is removed once it is older than `[retention] stale_staging_hours` (default 24), so a save that is still running is never disturbed.
- Only plain directories whose names are exactly a snapshot id or a leftover name are touched. A link or a file with such a name is left alone and reported, links inside a snapshot are removed, never followed, and anything else in the store folder is ignored. One folder that cannot be deleted is reported and the rest go on.

**Scheduled collection.** `terminus collect` reads the settings file (`--settings FILE`, by default `./settings.local.toml` if it exists), starts the gateway and runs the collector. With `--once` it collects now, once, and exits; without it, it keeps running and collects on `[collection] schedule_cron` until it receives SIGINT or SIGTERM. After every run, also one that stored nothing, it prunes with `[retention] snapshot_days` and `stale_staging_hours`. A run in progress is finished before a stop is noticed; a second signal gets the usual behaviour, so a stuck run can still be ended.

- **The schedule.** `schedule_cron` is a five-field cron expression (minute, hour, day of month, month, day of week) with lists, ranges, steps and month and weekday names. It is read in UTC, like snapshot ids, whatever the machine's time zone is. When both day of month and day of week are restricted, either one matches (the traditional rule). Shortcuts such as `@daily`, seconds, empty items, reversed ranges, out-of-range values and a schedule that can never match (`0 0 31 2 *`) are errors that stop start-up.
- **No catch-up.** Nothing runs at start-up, and a run that was missed (the machine was off, or the previous run overran its slot) is not made up for. After each run the runner waits for the first scheduled minute after that run finished. `--once` is the way to collect immediately.
- **A floor between runs.** A run never starts sooner than `[collection] min_minutes_between_runs` (default 15, at least 1) after the previous one started, whatever the schedule says, so a mistyped schedule such as `* * * * *` cannot hammer the devices. The per-device rate limit still applies inside every run.
- **One runner at a time.** Runs never overlap. A lock file (`.collect.lock`, mode 0600) in the snapshot folder is held for as long as a runner works; a second `terminus collect` against the same folder refuses to start. The operating system drops the lock when the process ends, so a killed runner never leaves it stuck.
- **A failing run does not stop the schedule.** An error in one run, in writing the snapshot or in pruning is logged by its class name and the next run is waited for.
- **Checked before anything is sent.** Bad schedule or retention settings, an empty inventory, an inventory the gateway refuses, a configuration command the gateway would refuse, an audit log that cannot be written, or another runner on the same folder all stop start-up with the problems listed, before any device is contacted.
- **Logs name no text.** Progress goes to standard error: snapshot ids, device names, counts and error class names, never configuration text, command output, credentials or an exception message. Standard output carries the summary of a `--once` run.
- **Exit codes.** 0: a `--once` run stored every device and pruned cleanly, or a scheduled loop was stopped on request. 1: a `--once` run finished with a failed device, nothing stored, or a pruning problem. 2: it could not start.
- **No other commands.** The command line has no way to run a command on a device, change one, or probe: the only device access is the collector's allowlisted reads through the gateway.

## Traffic records

Read from systems that already produce them. Terminus listens or reads; it never generates traffic.

- **NetFlow v5/v9 and IPFIX.** A collector listens on a configurable UDP port for flow exports from routers, switches and firewalls. Records are normalised to: time, source and destination address and port, protocol, bytes, packets, exporter, and input and output interface where present.
- **Firewall traffic logs over syslog.** Parsers for PAN-OS traffic logs, Cisco ASA connection messages, and Junos `RT_FLOW` session logs. These add the rule name or ID that matched, which is what lets Terminus flag allowlist entries that are never used.
- **Zeek connection logs.** Read `conn.log` (TSV or JSON) from a directory Zeek writes to.

All three feed one normalised flow model with a source tag, stored with a retention period from settings. Flow data is never committed and never leaves the deployment.

## Settings

Device inventory, allowlists, session-setup commands, timeouts, rate limits, collection schedule, flow listener ports, syslog parsers, and retention periods all live in a settings file with documented defaults. Credentials are referenced by name only.

## Acceptance checklist

- [ ] A command not on the allowlist is refused before anything is sent, and the refusal is logged.
- [ ] Every configuration-mode, commit, write, reload, clear and debug command is refused for every vendor, even when added to the allowlist.
- [ ] No module outside the gateway imports an SSH, NETCONF or device-API client, proven by lint and test.
- [ ] No credential appears in any log, error, database row or API response.
- [ ] No secret from the synthetic test configs survives redaction, and the redacted configs still parse in Batfish.
- [ ] NetFlow v5, v9 and IPFIX, the three firewall log formats and Zeek `conn.log` all normalise to the same flow model.
- [ ] Nothing in the collection layer sends a packet to the audited network apart from the read-only management sessions.
