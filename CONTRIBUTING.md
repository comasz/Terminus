# Contributing

Thanks for helping. Please read this, the [development guide](docs/development.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and [SAFETY.md](SAFETY.md) before opening a pull request.

## Licence of contributions

Everything you contribute is licensed under the project's [Apache License 2.0](LICENSE). You keep your copyright.

## Sign your commits (DCO)

Every commit must carry a Developer Certificate of Origin sign-off, certifying that you wrote the change or have the right to submit it under the project's licence, as set out at [developercertificate.org](https://developercertificate.org). Add it with `git commit -s`.

## Welcome

- Bug fixes and tests, especially tests that harden the device gateway and redaction.
- Support for more platforms, as read-only allowlist entries plus synthetic test configs.
- New flow and log parsers.
- New finding rules, with synthetic configs that trigger them.
- Clearer wording and documentation.

## Declined

- Any feature that changes, pushes to or "remediates" a device.
- Any way to send a command outside the gateway's read allowlist, or to bypass the configuration-mode refusal rules.
- Scanning, probing or any other traffic sent into the audited network.
- Real configurations, addresses, hostnames, rules, flows or findings anywhere in the repository, including tests and commit messages.
- Dependencies under GPL or AGPL in the application, or code copied from other projects without a compatible licence and a NOTICE entry.

## Before you open a pull request

- [ ] Commits are signed off (`git commit -s`).
- [ ] `task test`, `task lint`, `task check-secrets`, `task check-licences`, `task check-data` and `task check-gateway` pass.
- [ ] No device client was imported outside the `gateway` package.
- [ ] New settings have documented defaults.
- [ ] No credentials or real network data anywhere.

## Reporting security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
