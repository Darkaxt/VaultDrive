# VaultDrive

A Windows tool that mounts an encrypted [Cryptomator](https://cryptomator.org) vault (format 8) as a responsive drive letter, with the vault stored in a cloud-synced folder (Google Drive for Desktop). Rust core + WinFsp + native WPF tray app. Vaults stay fully compatible with official Cryptomator apps.

Status: under construction; there is nothing to install yet. The vault core and the migration helper work, a read-only drive (`vaultdrive-host`) is being tested. See [the design](docs/superpowers/specs/2026-12-19-vaultdrive-windows-design.md).

## Building

`cargo build --release` in a Visual Studio developer prompt. The bindings of WinFsp are generated during the build, which needs `libclang.dll` (set `LIBCLANG_PATH` to its folder) and the Windows headers (`INCLUDE`, set by the prompt). WinFsp itself is only needed to run `vaultdrive-host`.

## Acknowledgements

- [Cryptomator](https://github.com/cryptomator) — vault format and reference implementation.
- [cryptomator-cli (rfoerthe)](https://github.com/rfoerthe/cryptomator-cli) — its `cryptomator-core` crate is the base of `vaultdrive-core`; see [UPSTREAM.md](UPSTREAM.md).
- [oxcrypt](https://github.com/agucova/oxcrypt) — evaluated as an alternative starting point.
- [winfsp-rs](https://github.com/SnowflakePowered/winfsp-rs) / [WinFsp](https://github.com/winfsp/winfsp) — Windows filesystem layer.
