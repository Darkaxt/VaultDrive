# Upstream versions

What each part of `vaultdrive-core` was taken from and which upstream fixes it contains. Update the
row when a module follows a newer upstream release.

Base: the `cryptomator-core` crate of [cryptomator-cli](https://github.com/rfoerthe/cryptomator-cli)
at `30d4f86207d52c80d79c2c3df42b003afafdc4e0` (2026-09-14), a Rust port of
[cryptolib](https://github.com/cryptomator/cryptolib) 2.2.2 and
[cryptofs](https://github.com/cryptomator/cryptofs) 2.10.0. Compared against cryptofs 2.13.0 for the
fixes below.

Changed everywhere: ciphertext is read and written through `storage::Storage` instead of `std::fs`,
and the Unix-only parts are gone or conditional. The crate's `migration` module (formats 5 to 7) was
left out; VaultDrive opens format 8 only.

| Module | Follows | Differences and fixes |
|---|---|---|
| `crypto`, `masterkey_file`, `vault_config` | cryptolib 2.2.2, cryptofs 2.10.0 | none in the algorithms; passphrases count in their NFC form, and the form as typed is tried second |
| `vault`, `backup`, `durability` | cryptofs 2.10.0, Cryptomator desktop | storage only |
| `fs/open_file`, `fs/open_files` | cryptofs 2.13.0 | `CiphertextWriteGuard` (#377, #381, #382). Beyond Java: a replaced file is also recognised by its file ID, refused handles keep reading the old file, new handles get the new one, and a failed rename or delete leaves the open files as they were; storage work holds up only the paths it is about (`fs/claims`) |
| `fs/conflict_resolver` | cryptofs 2.13.0 | port of `C9rConflictResolver` with its tests. Beyond Java: read-only vaults are never renamed in, removed duplicates are listed once, alternative names are also limited by their encoded length, the final rename never replaces a file |
| `fs/dir_stream` | cryptofs 2.10.0 | uses the resolver above; entries come with type, size and times; a node without any type file is not listed but reported, and a directory that cannot be read right now stays listed |
| `fs/crypto_fs` | cryptofs 2.10.0 | a file replaces a file in one rename; copies are written under a temporary name first; a file never replaces a directory; a directory that holds any encrypted entry is not deleted, also when the listing hides it, and a refused delete removes nothing, `dirid.c9r` included; nodes can be opened as listed, which also reaches names that are not NFC |
| `fs` (rest) | cryptofs 2.10.0 | `name.c9s` is written only when it is missing or wrong, and in one step; files ending in an empty chunk, as cryptolib's whole-file writer leaves them since 2.2.1 when the size is a multiple of 32 KiB, have their real size instead of 0; `FileAttributes` has `read_only` instead of Unix mode and owner |
| `health` | cryptofs 2.10.0 | the generated long names in LOST+FOUND are long enough (#380, fixed in 2.12.1) |
| `recovery` | Cryptomator desktop | restored files are staged locally and copied into the vault's storage |
| `storage` | new | |
| `vaultdrive-host` | new | the mount uses [winfsp-rs](https://github.com/SnowflakePowered/winfsp-rs) 0.13.3 |
| `tools/fixture-gen`, `tests/fixtures` | cryptomator-cli | fixtures made with cryptofs 2.10.0; the tool now uses 2.13.0 and has the `accept` mode; `android_3_2_0` follows the write path of [Cryptomator for Android](https://github.com/cryptomator/android) 3.2.0 (`e2c9ee1fec5ddef9a01777998aa9b2d83ef25d51`) |
