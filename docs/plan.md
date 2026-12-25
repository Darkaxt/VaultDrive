# VaultDrive — staged plan and reconciliation ledger

Spec (authoritative): [docs/superpowers/specs/2026-12-19-vaultdrive-windows-design.md](superpowers/specs/2026-12-19-vaultdrive-windows-design.md).
Stages are GitHub issues #17–#25 (label `stage`). One ACTIVE stage at a time.

Design audit: AUTHORIZE at 7424000 (request vaultdrive-1797882572506); remaining findings fixed in 10149ef (#10, #16).

| Stage | Issue | Status |
|---|---|---|
| 0 Measure Drive for Desktop | #17 | COMPLETE |
| 1 vaultdrive-core | #18 | COMPLETE |
| 2 vaultdrive-migrate | #19 | COMPLETE |
| 3 Read-only mount | #20 | ACTIVE |
| 4 Read/write + write safety | #21 | planned |
| 5 Live changes + conflicts | #22 | planned |
| 6 WPF tray + protocol | #23 | planned |
| 7 Leaks, packaging | #24 | planned |
| 8 Owner data migration | #25 | planned |

## Interfaces between stages

- 0 → 1..8: the spec's "Drive for Desktop" section (sync mode, vault location rule, shortening threshold, placeholder guard).
- 1 → 3/4/5: `vaultdrive-core` crate API (vault open/create, path ↔ ciphertext mapping, chunked file I/O, conflict resolver, storage trait).
- 1 → 2: none (the helper works through any mounted drive letter).
- 3/4/5 → 6: host named-pipe protocol (defined in Stage 6, host side stubbed earlier).

## Review Focus

- A vault folder that is partly online-only/placeholder when unlocking.
- The phone writing the same file name while the PC has it open.
- A crash during a large write (media) and what the owner sees after.
- A source folder whose git state cannot be read during migration.
- Running the helper twice (resume after interruption) without duplicating or losing entries.

## Ledger

### Stage 0 (#17)
- Results: spec section "Google Drive for Desktop: measured"; raw evidence in `docs/stage0/`. Throwaway data removed from My Drive (in Drive's trash for 30 days) and from local scratch.
- Ruling: shortening threshold stays 220 - 261-char relative ciphertext paths work on the streaming drive - if wrong, deep paths fail to sync.
- Ruling: temporary-name-then-rename create rule kept - rename during upload measured clean - if wrong, orphan uploads.
- Resolved (owner, 2026-12-21): streaming mode on the existing Drive for Desktop drive, leveraging the owner's cache-trim tool. Spec Goal 3, Responsiveness baseline, migration precondition and unlock guard rewritten (rules S1–S7).
- Tracked deferral: S3 (survive storage vanishing) → Stage 3/4 host; S4 (trimmer skips while a vault is unlocked; host locks on workstation lock) → Stage 6, verified by a trimmer run with a vault unlocked; S7 (migration pauses on cache-disk reserve / pending uploads) → Stage 2.
- Stage 0 acceptance met: results recorded, threshold (220), paths and placeholder/unlock guard rules fixed in the spec. COMPLETE.
- Stage-closure assessment: no code produced; no design debt to schedule.

### Stage 1 (#18)
- Measured (2026-12-22, `docs/stage1/probe-file-ids.ps1`): on the streaming drive a file's Windows ID is stable across queries, writes, close, rename and upload, and changes when the file is replaced, which is possible while it is open. So replacement can be detected by ID. Deleting an open file there leaves its name visible until the handle closes: note for Stage 4 (recreating a name right after a delete).
- Measured (`docs/stage1/probe-open-handles.ps1`): on the streaming drive a file deleted while open keeps its name, and opening the path is denied (error 5) until the last handle closes; on NTFS the name is gone at once. Handles to replaced or deleted files keep reading there. Ruling: a denied attribute query on the path of an open file counts as "not there", so unsaved changes are reported as a conflict.
- Ruling: base is the whole `cryptomator-core` crate without its `migration` module - v1 is format 8 only - if wrong, the module can be added back.
- Ruling: `health` and `recovery` stay - the write gate and the owner's recovery key need them - cost: more code to maintain.
- Ruling: replacement is detected by file ID in addition to cryptofs' header and edge checks, only on changes and when a path is asked for again; reads of an old handle keep reading the old file - they never mix old and new - if a drive reports no stable IDs, only the cryptofs checks remain.
- Ruling: changes to a file somebody else replaced or changed are refused with `WriteConflict` and an event; the other writer's data stays - if wrong, the user has to save again under another name.
- Ruling: open files never write access times, and a read-only open writes no times - avoids uploads caused by reading.
- Ruling: conflict resolver differs from Java in four points (UPSTREAM.md): read-only vaults, duplicates listed once, UTF-8 length limit, no-replace rename - each avoids a lost or doubled entry.
- Ruling: a rename or copy of a file never replaces a directory; replacing a file is one atomic rename - otherwise a node could hold both a directory and a file.
- Ruling: the cost of the guard per write (one path ID query, header and edge reads) is accepted for now - measured in Stage 4 (tracked deferral: responsiveness numbers with the mount).
- Finding: since cryptolib 2.2.1 its `EncryptingWritableByteChannel` ends files whose size is a multiple of 32 KiB with an empty chunk; cryptofs calls that size invalid and shows the file as empty. Ruling: VaultDrive accepts the empty chunk and shows the real size - no cost found. Correction (2026-12-23): an earlier version of this line said Cryptomator for Android writes such files. It does not: version 3.2.0 uses that class but pins cryptolib 2.2.0, which leaves the empty chunk out. It would start to if the app moved to a later cryptolib.
- Tracked deferral: "new files appear under their real name only on first close" and the list of files open for writing → Stage 4 (write safety, #21), verified by its kill tests.
- Tracked deferral: case-insensitive lookup and display aliases → Stage 3 (#20), verified by its listing tests.
- Evidence (2026-12-23): `cargo test --workspace` 394 passed (all format 8 fixtures, 18 conflict resolver cases of the Java tests, write guard, storage); clippy clean with `-D warnings`; the 363 unit tests also pass with their files on the streaming drive.
- Evidence, write direction: `Gen accept` with cryptofs 2.13.0 opened the three vaults written by `tests/interop.rs` (defaults, SIV_CTRMAC, threshold 36), every file equal, health checks all GOOD: ACCEPTED. Negative control: an altered hash and a missing `dirid.c9r` are both reported: REJECTED.
- Stage-closure assessment: one owner for ciphertext access (`storage`), one size rule (`cleartext_size_of`), no obsolete path left; no consolidation stage needed.
- Owner decision (2026-12-23): no app download and no manual steps for the Android check; the app's open source is the reference. The fixture `android_3_2_0` is written by a port of the write path of Cryptomator for Android 3.2.0 (`tools/fixture-gen`, `Gen android`), including the 2.2.0 file writer. cryptofs 2.13.0 reads the same tree from it. Limit: it proves the format the source describes, not a run of the app itself. Tracked deferral: read one file uploaded by the real app → Stage 8 (#25), before the bulk copy.
- Finding: the app encrypts names as they come, while cryptofs and VaultDrive look for the NFC name. A phone file with a decomposed name (`e` + combining accent) is listed but cannot be opened (seen with cryptofs 2.13.0; the same lookup rule is in `fs/path.rs`). Tracked deferral → Stage 3 (#20): its per-directory name index maps every listed name to the stored one; verified by opening a file with a decomposed name.
- Evidence (2026-12-23): `cargo test --workspace` 394 passed with `android_3_2_0` in the clean fixtures (contents, unlock, file system and health tests; sizes 0 to 100,000 bytes including 32,768 and 65,536); clippy clean. The write direction was not rerun: library changes since are comments only.
- Stage 1 acceptance met as revised by the owner. COMPLETE.
- Audited by Claude Fable at beeb498 (request vaultdrive-1797982014521): AUTHORIZE, no blockers; 4 shoulds, 3 maintenance findings, 9 nits. All four shoulds were confirmed in the code and fixed: hidden nodes keep a directory (#26), `name.c9s` is replaced in one step and only when wrong (#27), storage work claims single paths instead of locking the registry (#28), passphrases are normalised (#29).
- Ruling: unlocking tries the NFC form first and then the passphrase as typed - Cryptomator for Android normalises only when the password is changed, not when a vault is created or unlocked, so an NFC-only unlock could shut out a vault made there - cost: a wrong passphrase that is not NFC takes two key derivations.
- Consolidation: the inline tests of `fs/crypto_fs` and `fs/open_file` and the time bookkeeping of open files have their own files (#30, #31); writing the masterkey file has one owner, `replace_masterkey_file`.
- Fixed nits: copies are synced before the rename (A9), moving a link does not remove an unknown node (A13), a leftover `masterkey.cryptomator.tmp` no longer blocks a password change (A14), link targets are limited in bytes (A16).
- Tracked deferrals: A8 (does the last close sync?) and sweeping leftover `.vdtmp` files → Stage 4 (#21), verified by its kill tests; A10 (a passing access error must not turn into a permanent conflict), A15 (closing revokes handles, needed for a forced lock) and the rest of A7 (#32: listings return type and size) → Stage 3 (#20), verified by its lock and listing tests; A11 (repeated event in read-only vaults) and A12 (a conflict copy of a long name listed twice) → Stage 5 (#22), verified by its conflict tests.
- Evidence (2026-12-23, after the audit fixes): `cargo test --workspace` 403 passed; clippy clean with `-D warnings`; cryptofs 2.13.0 opened the three rewritten vaults: ACCEPTED. On the streaming drive 368 of 371 unit tests passed while a build ran next to them; the other three, which do hundreds of rounds within 10 s, timed out there and passed when run again without that load.
- Follow-up audit by Claude Fable at 9621ecc: AUTHORIZE (6 issues fixed, 0 declined, #32 partly open for Stage 3). New nits → Stage 3 (#20), before the host uses the core: A17 (an undeletable directory that looks empty is reported as an event, not with its cleartext path in the log), A18 (an entry arriving during a directory delete can leave the directory without `dirid.c9r`), A19 (the random number lock is held while `create_dir` writes), A20 (time limits of three concurrency tests too tight for the streaming drive).

### Stage 2 (#19)
- Source ready for validation (2026-12-23): `crates/vaultdrive-migrate` (scan and report, decisions, project and build folder rules, copy with journal, zips, pacing, verification), its tests, and `tools/migrate-e2e.py` with a Cryptomator drive from `tools/fixture-gen`. Unexecuted at this point: everything.
- Ruling: approval is a number that names exactly one plan; `copy` refuses any other - so what is copied is what the owner read - cost: a new scan needs a new approval.
- Ruling: zips are written as a stream with data descriptors and hashed on the way - no seeking back means no chunk of the vault is written twice, and no temporary copy exists - every current unpacker reads them.
- Ruling: a project with one unreadable file is not zipped at all, and nothing on the target that the helper did not write is replaced - an incomplete zip would look complete.
- Ruling: git runs with a ceiling, so a damaged repository is an error and not answered by a repository around it, and names are compared without case like Windows does. A repository inside a build folder is a question for the owner.
- Ruling: pending uploads are the rows of Drive for Desktop's own `operations` table, read with the SQLite of Windows, read-only - Drive has no other interface for it - if a new version changes the table, the copy waits and says why, and `--no-pacing` is the way out.
- Ruling: times on the target may differ by 2 seconds (file systems store them differently); inside zips they are exact.
- Ruling: lock and unlock cannot be observed through a drive letter, so `verify` asks for a confirmation (`--remounted`).
- Ruling: git is asked a second time after a failure, one second later - in a real dry run on the old provider's virtual drive one call failed with "failed to stat ... Invalid argument" and turned a whole repository into questions; the same scan passed when repeated, so did every single call by hand; the cause inside that drive is not known - a lasting failure is still a question for the owner.
- Tracked deferrals → Stage 8 (#25): checking the real vault through official Cryptomator's or VaultDrive's own mount; comparing with the old provider's totals (`--expect-files`, `--expect-size`); the virus scanner exclusion; confirming the upload from a second device. Each needs the real vault or the owner's data; verified there before the source may be retired.
- Evidence (2026-12-23), gated: 10 unit and 13 integration tests passed, clippy clean with `-D warnings`, release build; two long tests passed on the build before the git retry (a zip member over 4 GiB; the pending uploads of a database in use), whose code has not changed since.
- Evidence, end to end (`tools/migrate-e2e.py`, release build, vault created and mounted by Cryptomator's own libraries): on a local disk and on the streaming drive with live pacing, the copy was killed twice and resumed (742 entries: 171 copied, 568 zipped, 3 left out, 0 failed); after a remount 566 files were read back with 0 problems; Cryptomator's health check found 0 problems; one damaged byte of ciphertext was found by `verify`.
- Evidence, real data: a read-only dry run over the owner's complete source (well over 100,000 entries) took about 70 s, found nothing unreadable and no placeholders, and gave the same plan number when repeated.
- `Gen accept`, changed when its health check became a command of its own, was run again on the three vaults of Stage 1: ACCEPTED.
- Stage-closure assessment: one owner each for the plan, the journal and the bucket of an entry; no file over 550 lines; the only state is the state folder; no consolidation stage needed.
- Audited by Astra 6.3 at 2a984e1 (request vaultdrive-1798020294745): BLOCK, 12 blockers and 1 should (#33-#45), all confirmed in the code. The evidence above is for the code before these fixes.
- Ruling: a state folder belongs to one source (by its path) and one target (by a marker file with a random name on it) - records say nothing about other places - cost: a small file on the target until the end; a source replaced under the same path, with equal names, sizes and times, is only noticed by `copy --recheck-source`.
- Ruling: the journal records staged, prepared and published; a doubt after a kill is settled by the hash of the file - cost: two flushes of the journal per file.
- Ruling: a file on the target is replaced only if this helper wrote it and it is unchanged; anything else is kept, and `--rewrite` moves it to another name first - never a silent loss - cost: damaged files need that option.
- Ruling: `verify` passes only with a receipt of a complete copy of the same plan; it checks and lists the files either way.
- Ruling: every repository around a folder is asked, a repository without an index is a doubt, and `exclude` does not leave out what git tracks (`exclude-all` does) - cost: more questions; a file in the last commit but no longer in the index counts as not tracked.
- Ruling: folders the old client does not sync are named (`--not-synced`) or denied (`--all-synced`) at every scan and settled one by one; an online-only file blocks even if it is left out - the spec wants the source fully present.
- Ruling: names that differ only in case or in composed characters stop the plan - on a vault drive they are one.
- Evidence after these fixes (2026-12-23), gated: 12 unit and 28 integration tests passed (one per finding, and the two long ones), clippy clean with `-D warnings`, release build; `tools/migrate-e2e.py` passed again on a local disk and on the streaming drive (two kills, resume, remount, verify, Cryptomator's health check, damaged byte found); the read-only dry run over the complete real source gave the same numbers as before, no questions and no blockers.
- Follow-up audit by Astra 6.3 at 465df27: BLOCK; 9 of 13 resolved, #33, #36, #42 and #44 partly open. All four confirmed and fixed: `verify` needs the marker file on the target, no existing file ever gets its time set (ours is written again, a foreign one needs the right time or `--rewrite`), a folder named as not synced and any `?` stay open until decided, everything must still be on this computer when a copy ends, and pacing asks only for the room of the next piece.
- Ruling: any `?` left in `decisions.txt` blocks, also one whose reason is gone - passing over it could hide a folder that never arrived - cost: the owner deletes a line.
- Tracked maintenance: #46 (split the integration tests by scenario) → before Stage 8 (#25), when the helper is touched again.
- Ruling: `copy --recheck-source` compares the contents of the whole source with the journal, once at the end and not at every scan. A file index was considered (owner, 2026-12-23): on the source's virtual drive there is no change journal, no change time and no lasting file number, and the index drops a notification that changes neither size nor date, so it cannot prove that nothing was replaced. Tracked deferral: this run is part of Stage 8 (#25), before the source may be retired.
- Finding (measured on the real source, read-only): its drive keeps no time for empty files; listed they are from 1970, opened they are from the present moment. 75 of them would have been refused as "changed since the scan" at every run. Now an empty file is compared by its size only; the end-to-end test has such a file.
- Finding (end to end, then measured with twelve dates): Windows refuses every time before 1980 (local time) on a WebDAV drive (error 87), with and without contents, and the copy counted such a file as failed at every run. The real source has 76 such files, all empty; 1,398 more are from local midnight of 1 January 1980 and are accepted. Ruling: where the target refuses such a time, and only then, the file is dated 2 January 1980 (UTC), which is in 1980 in every time zone; the journal keeps the time it was given, `copy` reports the number and `result.json` the names - contents matter more than a date no drive letter over WebDAV can hold - cost: those files show 1980 on such a target; a target that stores the time gets the real one.
- Evidence for the source sent to the third audit round (2026-12-23), gated: 13 unit and 30 integration tests passed, clippy clean with `-D warnings`, release build; `tools/migrate-e2e.py`, now with an undated empty file, a file from 1975 and a `--recheck-source` run that writes nothing, passed on a local disk and on the streaming drive. A trial copy of two real folders to a scratch folder (1,657 files, among them undated and 1980 ones; built before the date fallback, which this target does not need) with `--recheck-source` and `verify`: 0 problems; the source was only read.
- Third round by Astra 6.3 at 0d081b1: BLOCK; #33, #36 and #44 resolved, #42 open for two sibling folders whose names differ only in composed characters: a decision about one settled the other. Cause: decisions were matched partly exactly, partly by the folded name. Ruling: a path the owner gives (a decision, `--not-synced`) means the entry written exactly like it, everywhere; if the source has it only in another spelling, the scan stops and shows that spelling - a decision must never be redirected - cost: the owner copies names exactly; two such siblings of which one is absent need a rename.
- Evidence for the final source (1a6bbf9, 2026-12-23), gated: 13 unit and 31 integration tests passed, clippy clean with `-D warnings`, release build; `tools/migrate-e2e.py` passed on a local disk and on the streaming drive (two kills, resume, recheck, remount, 564 files read back with 0 problems, health check, damaged byte found). The two long tests passed at 0d081b1; what they cover has not changed since.
- Audited by Astra 6.3 at 1a6bbf9: AUTHORIZE (13 findings fixed, 0 declined; #46 tracked).
- Tracked deferrals → Stage 8 (#25), besides those above: the final `copy --recheck-source`, and a check that a vault mounted through WinFsp keeps times (none was installed; the date fallback was seen only on WebDAV).
- Stage-closure assessment after the fixes: paths of the owner have one identity rule, the journal is the only record of what was written; the only debt is #46. No consolidation stage. COMPLETE.

### Stage 3 (#20)
- Source ready for validation (2026-12-25): `crates/vaultdrive-host` (`names`, `view`, `session`, `watch`, `sys`, `mount`, `main`), its tests, `examples/testvault.rs` and `tools/mount-e2e.py`; in the core: type and size in listings (#32), access by stored node, revoking open files (A15), repeated queries when access is denied (A10), and A17 to A20. Unexecuted at this point: everything.
- Ruling: an alias is the name without what Windows forbids, plus ` [` + 6 hex digits of the SHA-256 of the exact name + `]` before the extension (more digits if taken); of names that are one to Windows the first in sorted order keeps its name, and real names win over aliases - the alias is the same at every unlock and on every PC - cost: when the twin that kept its name goes, the other one loses its alias.
- Ruling: names are compared in NFC and with the upper case of the Windows kernel, not that of Unicode - WinFsp's driver compares the answer to an open with that table and refuses one that differs in more than case; an open by another composition is answered with the name as asked for.
- Ruling: links to files are followed, links to folders are shown as a file that cannot be opened - following them would make some trees endless for backup and search tools - cost: such folders are reached only by their real path.
- Ruling (S3): every failure makes the host look at `vault.cryptomator`, as does a timer every 2 seconds; the vault is locked when two looks half a second apart fail, not at the first failed read - one failed download or a damaged file must not close the drive - cost: up to 2.5 seconds until a lost storage is noticed.
- Ruling: locking takes the ciphertext files from everybody and waits at most 10 seconds for reads on their way; if one hangs in the storage longer, the process ends, which takes the keys and the drive along.
- Ruling (A10): a denied query for a file's ID is repeated for 3 seconds before the file counts as deleted; a lasting denial still does, as measured in Stage 1.
- Ruling: a directory that cannot be read right now stays listed; a node without a type file is hidden and reported.
- Ruling: files on the read-only drive do not have the read-only attribute - copies would inherit it; the volume itself refuses changes.
- Ruling: a file is opened by its first read, not by looking at it - Explorer asks for the attributes of everything it shows, which would download every header.
- Ruling: listings are kept for 10 seconds, the kernel's answers for 5 - changes from other devices show up without the watcher of Stage 5.
- Ruling: the host prints kinds of events only, once each - names from the vault do not belong in a log.
- Ruling: unlocking for a read-only drive still writes the `.bkup` files like Cryptomator does, if it can.
- Tracked deferrals: a refused write to an aliased entry, sizes of unsaved files in listings, the list of files open for writing at a forced lock → Stage 4 (#21), verified by its write tests; the time to mount the full migrated vault → Stage 8 (#25), measured there; here it is measured with a generated vault.
- Evidence without a drive (cc95102, 2026-12-25), gated: `cargo test` for the core and the host 434 passed (2 ignored, as before), clippy clean with `-D warnings`, release build; without WinFsp the host says so and ends with exit code 4.
- Audit deferred to 2026-12-26T22:51Z: quota (request for cc95102). Nothing of this stage is installed before its verdict; the check script runs the build only on generated vaults.
- WinFsp 2.2.26323 installed on the test PC (2026-12-25). First real mount, on a local disk and on the streaming drive: contents, names, aliases, locks and vanished storage (locked after 0.5 s) passed. Found and fixed: a file could be opened for writing on the read-only drive, only the write itself was refused; now the access rights are read-only.
- Finding (measured): the streaming drive takes about 0.27 ms for a read of any size up to 64 KiB, so reading chunk by chunk cannot exceed 120 MiB/s there (first run: large file 78 of 370 MiB/s, 1 MiB document 51 of 16 ms). Ruling: a read asks for up to 32 neighbouring chunks at once - in a file open for writing the ciphertext is dropped when the request ends, so nothing gets older than before. A file that is only read and read in sequence gets its next part (128 KiB to 1 MiB) while the reader is busy with this one, as Windows does it for plain files - cost: up to 2 MiB of memory per such file, and one part too many when the reader stops. Its benefit is not measured yet; if a comparison of both builds in turns shows none, it is removed like the threads. Whole chunks are decrypted straight into the reader's buffer: through the cache each was copied and wiped once more, and the large file was at 48% to 56% of plain, on both sides of the limit. Decrypting on several threads was tried and measured to make no difference, so it is not done.
- Evidence (2026-12-25, final source of this day), gated: `cargo test` for the core and the host 436 passed, clippy clean with `-D warnings`, release build. `tools/mount-e2e.py` on the streaming drive: all 28 checks of behaviour and the listing and mount times passed (contents, times, names, refused changes, locks, vanished storage).
- Open (blocker for closing the stage): the thresholds for a 1 MiB document and for the large file. Runs of this day gave 44% to 56% of plain for the large file with builds before the read-ahead; the only run with it was made during heavy downloads to the same drive (plain itself between 18 and 239 MiB/s) and says nothing. To be measured again, in turns with the build before it, when the drive is quiet.
