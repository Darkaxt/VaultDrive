# VaultDrive

A Windows tool that mounts an encrypted [Cryptomator](https://cryptomator.org) vault (format 8) as a responsive drive letter, with the vault stored in a cloud-synced folder (Google Drive for Desktop). Rust core + WinFsp + native WPF tray app. Vaults stay fully compatible with official Cryptomator apps.

Status: design under review; no code yet. See [the design](docs/superpowers/specs/2026-12-19-vaultdrive-windows-design.md).

## Acknowledgements

- [Cryptomator](https://github.com/cryptomator) — vault format and reference implementation.
- [oxcrypt](https://github.com/agucova/oxcrypt) and [cryptomator-cli (rfoerthe)](https://github.com/rfoerthe/cryptomator-cli) — Rust format-8 implementations evaluated as the core's starting point.
- [winfsp-rs](https://github.com/SnowflakePowered/winfsp-rs) / [WinFsp](https://github.com/winfsp/winfsp) — Windows filesystem layer.
