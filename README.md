# Disk Arcana

> Open-source self-hosted file synchronisation engine for AI knowledge bases.
> Built for Obsidian-style vaults where mass file-sync products (Syncthing,
> Dropbox, iCloud) corrupt code subprojects, embedding stores, and AI agent
> state.

> **Warning: possible data loss.** Disk Arcana v0.1.0, v0.1.1, v0.1.2 and the current main branch can overwrite or delete your files, on your devices and on the server, without keeping a conflict copy. Stop the sync on every device and on the server now. Keep a separate copy of each synced folder outside Disk Arcana. Before any update, copy the folder on every device again.

**Status:** releases v0.1.0 to v0.1.2 are published and sync runs. Because of the
warning above, do not use it on files you cannot lose.

## Architecture

```
+----------------------------------------+        +----------------------------+
|              disk-client               |  gRPC  |        disk-server         |
|  (file watcher, scanner, reconciler)   | <----> | (multi-node coordinator,   |
|                                        |        |  conflict broker, store)   |
+----------------------------------------+        +----------------------------+
                |                                              |
                v                                              v
          local SQLite                                   server SQLite
          (files, tombstones,                             + nodes table
           sync_queue, conflicts)
```

## Obsidian plugin

The desktop-only plugin under `plugins/obsidian/` is a thin UI over the local
daemon. It accepts only an unauthenticated HTTP loopback URL (default
`http://127.0.0.1:9444`); it never opens the SQLite database or performs sync
itself.

```bash
cd plugins/obsidian
npm install
npm test
npm run typecheck
npm run build

# Exact-port integration with a disposable real daemon, production SQLite
# MetaDb, and temporary filesystem shares. Refuses to run if :9444 is occupied.
cd ../..
bash scripts/test-obsidian-integration.sh
```

Install `manifest.json`, `main.js`, and `styles.css` into an Obsidian vault's
`.obsidian/plugins/disk-arcana/` directory for a local desktop smoke test.

## Archive folders (DISK-0009)

Indexed `.disk-archive` snapshots (zstd + BLAKE3) via `disk archive create|list|restore`.
See `docs/archive-folders.md`.

Crates:

- `disk-proto`   — generated tonic bindings, single source of truth for the wire format.
- `disk-core`    — types, errors, config, metadata DB, sync traits.
- `disk-server`  — server daemon binary.
- `disk-client`  — client daemon binary.
- `disk-cli`     — operator CLI (`disk init`, `disk status`, ...).

## Phase Roadmap

| Phase        | Tasks            | Status |
| ------------ | ---------------- | ------ |
| Foundation   | DISK-0002        | in-progress (this scaffold) |
| Core sync    | DISK-0003        | planned |
| Transport    | DISK-0004        | planned |
| Server       | DISK-0005        | planned |
| Client       | DISK-0006        | planned |
| Conflicts    | DISK-0007        | planned |
| v1.0 MVP     | DISK-0008..0014  | planned |
| v1.5 / SaaS  | DISK-0015..0030  | planned |

The full backlog and PRD live in the upstream Datarim project.

## Build

Requirements: Rust stable (`rustup install stable`), `protoc` 25+
(`brew install protobuf` / `apt-get install protobuf-compiler`).

```sh
cargo build --workspace --all-features
cargo test  --workspace --all-features
```

### Windows (DISK-0013)

Cross-compile target: `x86_64-pc-windows-msvc`. CI runs on every PR via
`.github/workflows/windows.yml`.

```powershell
# Local smoke (no admin)
cargo build --release -p disk-cli
.\scripts\test-windows-smoke.ps1 -Binary .\target\release\disk.exe

# Portable zip (operator)
.\scripts\bundle-windows.ps1 -Binary .\target\release\disk.exe
```

- Install (admin): `scripts/install-windows.ps1`
- VM validation playbook: `docs/runbooks/DISK-RB-008-windows-vm-e2e.md`
- Platform notes: `docs/windows-platform-notes.md`

The Phase 1 binaries are stubs that print their version and exit:

```sh
cargo run --bin disk-server
# disk-server v0.0.1 (Phase 1 stub)
```

## Configuration

Copy `disk.toml.example` → `disk.toml`. The schema is consumed by `disk-core`
in Phase 1 and by the daemons starting from DISK-0006.

## Security

See [`SECURITY.md`](SECURITY.md) for responsible disclosure. The Phase 1 attack
surface is empty (no daemon, no network, no user data) but the proto/SQLite
schema is locked in here — contributing rules in
[`CONTRIBUTING.md`](CONTRIBUTING.md) preserve forward compatibility.

## About

Disk Arcana is a project of the Laboratory of Autonomous Systems and Technologies (LAST), Arcanada: <https://arcanada.ai/en/>. Contact: mail@arcanada.ai.

Project page: <https://arcanada.ai/en/ecosystem/disk-arcana>.

## License

[MIT](LICENSE).
