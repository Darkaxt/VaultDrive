# VaultDrive — Windows encrypted drive over a synced cloud folder (design)

Date: 2026-12-19. Status: draft, under pre-implementation audit. "VaultDrive" is a working name.

## Intent and why

The owner pays a commercial end-to-end-encrypted cloud service only for its encryption, while already holding ample Google Drive storage. He wants the same guarantee on Google Drive — the provider never sees file contents or names — with his own tool. His rule for new Windows desktop tools: Rust backend, native WPF (.NET) frontend; no web-rendered UI.

Contents to protect, under 1 TB in total: current and old documentation, old source-code projects, personal media.

Day to day on Windows the owner needs exactly one thing: **a responsive mapped drive letter** showing the decrypted files.

Android comes later (separate design). Until then the stock Cryptomator Android app is the phone client, which is why vault compatibility is a hard rule.

## Goals

1. Unlock an encrypted vault and expose it as a drive letter in Explorer; read/write like a normal disk, responsive (folder listing and opening files feel local).
2. Vault on disk is **Cryptomator vault format 8**, compatible both ways: official Cryptomator (desktop and Android) opens any vault VaultDrive creates or modifies, and VaultDrive opens vaults made by official Cryptomator.
3. Vault lives in a folder synced by **Google Drive for Desktop in mirror mode** (full local copy). VaultDrive never talks to Google; it only reads/writes the local encrypted folder.
4. Small WPF tray app: create vault, unlock (password), lock, change password, show recovery key once at creation; auto-lock on sleep / idle timeout.
5. One-time migration helper: moves the contents of an existing local folder (the old provider's sync drive) into the vault, verified.
6. Rust vault core is a separate library so the later Android app can reuse it.

## Non-goals (v1)

- Talking to the Google Drive API, sharing links, version history UI, web access.
- Android app (later; core must be reusable).
- Windows Hello unlock (later).
- Multiple concurrent vaults (nice to have, not required).
- Scheduled backups (a plain folder copy of the encrypted vault works).

## Anti-goals (failure even if it works)

- A vault that official Cryptomator cannot open, or any custom/"improved" format or silent migration of an existing vault.
- Password, master key or decrypted file contents written to disk by VaultDrive (no plaintext caches, no key files; zeroize keys on lock).
- Data loss or corruption from sync interplay (e.g. torn encrypted files uploaded, conflict copies silently ignored).
- A web-rendered UI (Electron/Tauri/WebView2).
- A sluggish drive (the whole point is "responsive").

## Constraints

- Rust core + WinFsp mount (Windows user-mode filesystem driver) + WPF (.NET) UI.
- WinFsp must be installed (one-time admin install).
- No decrypted caches on disk.
- Drive letters are configurable; neither VaultDrive's letter nor Drive for Desktop's may collide with existing drives.

## Approaches considered

1. **Shared Rust core, WPF on Windows, Kotlin on Android calling the same core** — CHOSEN by owner. One crypto implementation, tested once against official reference vaults.
2. Rust+WPF on Windows, fork the official Android app — faster phone path, but two crypto code bases and a Java fork to keep in sync.
3. Rust+WPF on Windows only, stock Cryptomator on phone — least work, no tailored phone experience.

Rejected earlier: forking Cryptomator desktop (Java/JavaFX, violates the Rust+WPF rule); VeraCrypt-style single container (whole-container resync on the cloud, corruption risk with two writers, no Android).

## Decided parts of the how

- Vault engine starts from an existing Rust format-8 implementation rather than from scratch. Candidates (builder evaluates and picks; port or vendor as needed, acknowledging the source):
  - `agucova/oxcrypt` — `oxcrypt-core` crate, read/write format 8, MPL-2.0, Wycheproof/property/fuzz tests; no Windows mount backend (we add WinFsp).
  - `rfoerthe/cryptomator-cli` — Rust port of Cryptomator's cryptolib/cryptofs; ships 12 reference vaults created by the official Java app — use these as compatibility fixtures regardless of which core is chosen.
- Mount via WinFsp using `winfsp-rs` (SnowflakePowered) bindings.
- Storage provider = Google Drive for Desktop, mirror mode.
- UI = WPF tray app; Rust core exposed to .NET (FFI or a local process boundary — builder's call).

## Responsiveness requirements

- Directory listings and file opens served from the local mirror; decrypted-name and directory-ID lookups cached **in memory** only.
- Acceptance: on a vault holding the migrated set, browsing a folder of a few hundred entries in Explorer and opening a typical document feel indistinguishable from a plain local folder (builder proposes concrete timing thresholds and measures them against a plain local folder).
- Writes must never let the sync client upload a torn or corrupt encrypted file, and must never corrupt the vault. Method is the builder's (Cryptomator itself writes encrypted chunks in place; whole-file temp+rename for multi-GB media is not required).

## Live changes and conflicts

- The vault changes underneath an unlocked mount: the phone (stock Cryptomator Android, later our app) uploads camera captures into it, and Drive for Desktop pulls those in. The mount must watch the encrypted folder, invalidate its in-memory caches and show new files without a remount. A file changing under an open handle may fail that handle's I/O cleanly; it must not corrupt anything.
- Sync conflict copies are handled the way official Cryptomator handles them (renamed to a visible "name (Conflict n)" entry), so both clients agree.

## Locking with open files

- Lock / auto-lock never force-unmounts over unsaved data. With open handles, the tray app warns and locks once they close; idle auto-lock is skipped while handles are open. On sleep: flush, and lock if no handles are open, otherwise lock on resume after warning.

## Plaintext leakage scope

- VaultDrive itself writes no plaintext or keys to disk (hard rule).
- On the mounted volume it suppresses what it can per volume without admin or machine-wide changes: no Windows Search indexing, no Explorer thumbnail cache for the vault drive. Leakage by other apps (Office autosave, %TEMP%, Recent lists) and by pagefile/hiberfil is out of scope for v1 and documented as such.

## Migration helper (one-time)

- Source: a local folder (the old provider's sync drive). First check that its contents are fully present locally (none online-only / placeholder); fetch anything missing before migrating.
- Old source-code projects: one zip per project, because thousands of tiny files are slow on cloud sync. Projects are detected by markers (`.git`, `Cargo.toml`, `*.sln`/`*.csproj`, `package.json`, `build.gradle*`, etc.). A dependency/build folder is excluded only when its matching marker is present (`node_modules` with `package.json`, `target` with `Cargo.toml`, `bin`/`obj` with a .NET project, `build`/`.gradle` with Gradle). The helper shows the detected project list and every exclusion for the owner to review before anything is written. Documentation and media are copied as plain files.
- Verification: manifest of source hashes. Plain files must read back hash-identical through the mount. For zips, every non-excluded source file must appear hash-identical inside the zip, and a report lists every excluded file. Then open the vault once with official Cryptomator to prove compatibility.
- Upload of ~1 TB to the cloud must finish before the migration counts as done; start early.
- Build order: the mount's read/write path and the migration helper come first, because they decide whether VaultDrive or official Cryptomator (as a one-off filler; VaultDrive takes over the same vault later) performs the migration. That decision is the owner's, taken shortly before the old subscription renews.

## Left to the builder

- Which Rust core to start from (oxcrypt-core vs cryptomator-cli port), and how it's integrated.
- Rust↔.NET boundary design.
- Cache design, timing thresholds and how they're measured.
- Exact auto-lock timeout default, tray UX details, drive-letter selection UX.
- Packaging/installation of the app and the WinFsp prerequisite.
- How the migration helper is delivered (part of the app or a separate tool).

## Open points for the owner

- Migration timing (VaultDrive vs official Cryptomator filler) — deferred by the owner to shortly before the old subscription renews.
