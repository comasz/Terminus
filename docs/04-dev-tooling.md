# Dev tooling

> Part of Terminus, licensed under Apache-2.0.

One task runner holds every command a developer needs, so nobody has to remember ad hoc shell commands, and nothing in the toolchain can change a device.

## Task runner

Use [Task](https://taskfile.dev) (go-task) with a single `Taskfile.yml` at the repo root. Every public task has a one-line `desc`, so `task --list` documents it.

| Task | What it does | Notes |
| --- | --- | --- |
| `setup` | Create the virtualenv, install dependencies, create `.env` from `.env.example` if missing | Never prints key values |
| `test` | Run all unit tests | Synthetic configs and flows only; Batfish mocked |
| `test-integration` | Run tests that need a local Batfish service | Skips cleanly when Batfish is not running |
| `lint` | Ruff, mypy (strict), and the gateway import rule | |
| `format` | Auto-format the code | |
| `check-secrets` | Scan the working tree and staged changes for keys and tokens | Fails on any finding |
| `check-licences` | List dependency licences and fail on any not allowed by the development guide | |
| `check-data` | Fail if configs, flow data, logs, databases or exports are tracked by git | Also fails on a tracked `register.local.*` or `settings.local.*`, on any register other than `register.example.toml`, and on a network in the example register that is not a reserved documentation network |
| `check-gateway` | Fail if any module outside `gateway` imports an SSH, NETCONF or device-API client | Core safety invariant. One reviewed exception: `envmodel/netbox_http.py` may import `http.client` (and nothing else banned) to read NetBox, which is an inventory system and not a device |
| `batfish-up` | Start a local Batfish container for integration tests | Local only: the port is published on this machine's loopback address, and the image is pinned by digest. `batfish-down` stops it |
| `dashboard` | Start the API and dashboard locally over synthetic data | |

**Tasks that must never exist:** anything that sends a command to a device outside the scheduled read-only collection; anything that changes a device; anything that prints secrets or the `.env` file; anything that sends traffic into a network.

## Continuous integration

Run on every pull request and push to main: `test`, `lint`, `check-secrets`, `check-licences`, `check-data` and `check-gateway`. Integration tests with Batfish may run as a separate, optional job. In the GitHub repository settings, turn on secret scanning with push protection and Dependabot alerts.
