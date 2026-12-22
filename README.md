# VaultDrive

A Windows tool that mounts an encrypted [Cryptomator](https://cryptomator.org) vault (format 8) as a responsive drive letter, with the vault stored in a cloud-synced folder (Google Drive for Desktop). Rust core + WinFsp + native WPF tray app. Vaults stay fully compatible with official Cryptomator apps.

Status: the vault core is being built; there is nothing to install yet. See [the design](docs/superpowers/specs/2026-12-19-vaultdrive-windows-design.md).

## Acknowledgements

- [Cryptomator](https://github.com/cryptomator) — vault format and reference implementation.
- [cryptomator-cli (rfoerthe)](https://github.com/rfoerthe/cryptomator-cli) — its `cryptomator-core` crate is the base of `vaultdrive-core`; see [UPSTREAM.md](UPSTREAM.md).
- [oxcrypt](https://github.com/agucova/oxcrypt) — evaluated as an alternative starting point.
- [winfsp-rs](https://github.com/SnowflakePowered/winfsp-rs) / [WinFsp](https://github.com/winfsp/winfsp) — Windows filesystem layer.
