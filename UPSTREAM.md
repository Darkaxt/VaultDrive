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
| `fs/open_file`, `fs/open_files` | cryptofs 2.13.0 | `CiphertextWriteGuard` (#377, #381, #382). Beyond Java: a replaced file is also recognised by its file ID, handles of the old one are refused reading and writing (a file that was only deleted can still be read), new handles get the new one, a write at the end or a new size counts from the size the file has then, and a failed rename or delete leaves the open files as they were; storage work holds up only the paths it is about (`fs/claims`) |
| `fs/conflict_resolver` | cryptofs 2.13.0 | port of `C9rConflictResolver` with its tests, see [below](#conflict-resolver) |
| `fs/dir_stream` | cryptofs 2.10.0 | uses the resolver above; entries come with type, size and times; a node without any type file is not listed but reported, and a directory that cannot be read right now stays listed |
| `fs/crypto_fs` | cryptofs 2.10.0 | a file replaces a file in one rename; copies are written under a temporary name first; a file never replaces a directory; a directory that holds any encrypted entry is not deleted, also when the listing hides it, and a refused delete removes nothing, `dirid.c9r` included; nodes can be opened as listed, which also reaches names that are not NFC |
| `fs` (rest) | cryptofs 2.10.0 | `name.c9s` is written only when it is missing or wrong, and in one step; files ending in an empty chunk, as cryptolib's whole-file writer leaves them since 2.2.1 when the size is a multiple of 32 KiB, have their real size instead of 0; `FileAttributes` has `read_only` instead of Unix mode and owner |
| `health` | cryptofs 2.10.0 | the generated long names in LOST+FOUND are long enough (#380, fixed in 2.12.1) |
| `recovery` | Cryptomator desktop | restored files are staged locally and copied into the vault's storage |
| `storage` | new | |
| `vaultdrive-host` | new | the mount uses the library below |
| `vendor/winfsp` | [winfsp-rs](https://github.com/SnowflakePowered/winfsp-rs) 0.13.3 (crates.io, LGPL-3.0) | as published, without its warnings and with one correction in `src/notify/timer.rs`: `FspFileSystemNotifyEnd` is called only after a `FspFileSystemNotifyBegin` that succeeded |
| `tools/fixture-gen`, `tests/fixtures` | cryptomator-cli | fixtures made with cryptofs 2.10.0; the tool now uses 2.13.0 and has the `accept` mode; `android_3_2_0` follows the write path of [Cryptomator for Android](https://github.com/cryptomator/android) 3.2.0 (`e2c9ee1fec5ddef9a01777998aa9b2d83ef25d51`) |

## Conflict resolver

Reference: `org.cryptomator.cryptofs.dir.C9rConflictResolver` of
[cryptofs](https://github.com/cryptomator/cryptofs) 2.13.0 and its test class. What it does, and what
`fs/conflict_resolver` does:

| cryptofs | here |
|---|---|
| a node whose name is the encrypted name and nothing else is listed as it is | the same |
| a name that starts with a dot is left alone and not listed | the same |
| a copy whose real name is free is renamed to that | only when it is complete, that is when it holds exactly one known type file of a possible length; its other parts still arrive under the old name |
| a directory or link with the same id or target as the node under the real name is deleted with everything in it | ids and targets must be equal to the last byte, where cryptofs ignores what follows an id: here a folder with such an id has contents of its own; the copy is removed file by file, only if there is one type file and the long name and nothing else in it, and only if neither node changed since they were compared |
| a directory and a link, or directories with different ids, are different things: the copy gets a name of its own | the same |
| an incomplete type file on either side: nothing is done yet | the same |
| the new name is the old one with the suffix of the sync client, limited to what the vault allows; the extension stays | the same; also limited by the encoded length, which is what counts |
| if that is taken, ` (1)` to ` (9)` are tried | the same |
| if all are taken, the copy stays and is not listed | the same |
| a rename replaces nothing, by looking first | the rename itself fails if there is something |
| resolved and failed conflicts are events | the same; one that every listing finds again is passed on once |

Beyond cryptofs:

- copies of shortened nodes (`.c9s`) are resolved in the same way. The long name inside is written
  first and the node renamed after that; a node that changed since it was looked at, or whose long name
  is another one by then, is left for the next listing.
- a vault that is opened read-only is not changed. A copy is listed under the real name if there is
  nothing else with it, and the first one if there are several.
- a removed duplicate is not listed a second time.
- two listings at once do not resolve the same directory at the same time.
