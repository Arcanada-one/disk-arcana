# Installation

Disk Arcana ships a **client** (`disk` CLI + daemon) and a **server** (`disk-arcana-server`).
This guide covers the client; server deployment is operator-run on Linux.

## Public download origin

The canonical public installer URL is **`https://disk.arcanada.ai/install.sh`**, served through
Cloudflare (proxied). Verified 2026-08-10: HTTP 200, `content-type: text/x-shellscript`.

The script resolves the latest [GitHub Release](https://github.com/Arcanada-one/disk-arcana/releases)
tag and downloads the matching platform asset. Pin a version when reproducibility matters:

```bash
curl -fsSL https://disk.arcanada.ai/install.sh | DISK_VERSION=v0.1.1 sh
```

**Note:** Direct public-IP hairpin to the origin host may fail (SYN drop on prod `:443`); use the
`disk.arcanada.ai` hostname or GitHub Releases URLs. Do not rely on MagicDNS for the public install
surface.

## Quick install (Linux x86_64)

When a release asset is published:

```bash
curl -fsSL https://disk.arcanada.ai/install.sh | sh
```

Or download the script and inspect before running:

```bash
curl -fsSL https://disk.arcanada.ai/install.sh -o install.sh
less install.sh
sh install.sh
```

Environment variables:

| Variable | Default | Purpose |
|----------|---------|---------|
| `DISK_INSTALL_PREFIX` | `/usr/local/bin` | Binary destination |
| `DISK_VERSION` | latest GitHub release | Pin a tag (e.g. `v0.1.1`) |

## Build from source

Requirements: Rust stable, `protoc` 25+.

```bash
git clone https://github.com/Arcanada-one/disk-arcana.git
cd disk-arcana
cargo build --release -p disk-cli
sudo ./scripts/install-linux.sh --binary ./target/release/disk
```

## macOS

Release **v0.1.1+** ships notarized, Developer ID–signed CLI assets on GitHub:

| Asset | Architecture |
|-------|----------------|
| `disk-macos-arm64` | Apple Silicon |
| `disk-macos-x86_64` | Intel |

Install (recommended):

```bash
curl -fsSL https://disk.arcanada.ai/install.sh | sh
```

After install, confirm Gatekeeper trust:

```bash
spctl -a -vv -t execute "$(command -v disk)"
# expect: accepted / source=Notarized Developer ID
```

Signing pipeline: [DISK-RB-013](runbooks/DISK-RB-013-macos-cli-release-signing.md). Linux hosts can
verify release assets with `./scripts/verify-macos-release-assets.sh` (packaging probe only).

Or build from source:

```bash
cargo build --release -p disk-cli
sudo ./scripts/install-macos.sh --binary ./target/release/disk
```

## Windows

Download `disk-arcana-windows-x86_64.zip` from [GitHub Releases](https://github.com/Arcanada-one/disk-arcana/releases)
or build locally, then follow `docs/runbooks/DISK-RB-008-windows-vm-e2e.md`.

## After install

1. Copy `disk.toml.example` → `/etc/disk-arcana/disk.toml` (Linux) or edit the seeded file.
2. Enroll: see operator runbook DISK-RB-001 (token + `disk enroll`).
3. Check status: `curl -sf http://127.0.0.1:9444/status | jq .`

## CLI environment variables

Several `disk` subcommands read environment variables as fallbacks when the corresponding
command-line flag is omitted. In every case, an explicit CLI flag takes precedence over the
environment variable.

| Variable | Used by | Default and precedence |
|----------|---------|------------------------|
| `DISK_API_BASE` | `disk versions`, `disk snapshots`, `disk trash`, `disk sharing`, `disk selective-sync`, `disk agents`, `disk org` | `--api` wins over `DISK_API_BASE`; defaults to `http://127.0.0.1:9446` when unset. Trailing `/` characters are removed. |
| `DISK_ACCESS_TOKEN` | `disk versions`, `disk snapshots`, `disk trash`, `disk sharing`, `disk selective-sync`, `disk agents`, `disk org`; optionally `disk daemon start` (stale-embedding reports) | No default. `--token` wins over `DISK_ACCESS_TOKEN`. Missing or empty values fail with an error in the HTTP subcommands (`disk daemon start` skips reporting when unset or empty). |
| `DISK_ADMIN_TOKEN` | `disk admin pending-token` | No default. `--admin-token` wins over `DISK_ADMIN_TOKEN`. Failing to set either produces an error. |
| `HOSTNAME` / `COMPUTERNAME` | `disk enroll`, `disk import-state` | `--node-id` wins (and bootstrap file `node_id_hint` in `disk enroll`), then `HOSTNAME`, then `COMPUTERNAME`, then `disk-node`. |

Notes on unset versus empty values:

- `DISK_ACCESS_TOKEN`: an empty value (`""`) in either `--token` or `DISK_ACCESS_TOKEN` is rejected
  with the same error as an unset token.
- `DISK_API_BASE`, `DISK_ADMIN_TOKEN`, and `HOSTNAME`: a set environment variable stops fallback
  lookup even when its value is empty.
- Keep bearer and admin tokens out of shell history and committed configuration files.

## Uninstall

- Linux: `scripts/uninstall-linux.sh` (when present) or disable `disk-arcana.service` and remove unit.
- Windows: `scripts/uninstall-windows.ps1` (portable zip).

## Related

- [README](../README.md)
- [Windows platform notes](windows-platform-notes.md)
- [OWASP gRPC checklist](security/OWASP-gRPC-audit.md)
