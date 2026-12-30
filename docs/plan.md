# VaultDrive — staged plan

Spec (authoritative): [docs/superpowers/specs/2026-12-19-vaultdrive-windows-design.md](superpowers/specs/2026-12-19-vaultdrive-windows-design.md).
Stages are GitHub issues #17–#25 (label `stage`, milestone "VaultDrive for Windows"), one active at a time. The issues are the only record of status, rulings and evidence.

Design audit: AUTHORIZE at 7424000 (request vaultdrive-1797882572506); remaining findings fixed in 10149ef (#10, #16).

| Stage | Issue |
|---|---|
| 0 Measure Drive for Desktop | #17 |
| 1 vaultdrive-core | #18 |
| 2 vaultdrive-migrate | #19 |
| 3 Read-only mount | #20 |
| 4 Read/write + write safety | #21 |
| 5 Live changes + conflicts | #22 |
| 6 WPF tray + protocol | #23 |
| 7 Leaks, packaging | #24 |
| 8 Owner data migration | #25 |

## Interfaces between stages

- 0 → 1..8: the spec's "Drive for Desktop" section (sync mode, vault location rule, shortening threshold, placeholder guard).
- 1 → 3/4/5: `vaultdrive-core` crate API (vault open/create, path ↔ ciphertext mapping, chunked file I/O, conflict resolver, storage trait).
- 1 → 2: none (the helper works through any mounted drive letter).
- 5 → 6: the event `IN_USE_ELSEWHERE` and what the beacons say; the tray shows where a file is in use and can let the owner edit it anyway.
- 3/4/5 → 6: host named-pipe protocol (defined in Stage 6, host side stubbed earlier).

## Review Focus

- A vault folder that is partly online-only/placeholder when unlocking.
- The phone writing the same file name while the PC has it open.
- A crash during a large write (media) and what the owner sees after.
- A source folder whose git state cannot be read during migration.
- Running the helper twice (resume after interruption) without duplicating or losing entries.

## Parts of Stage 6

Each part is written from a few files, merged, then built, checked and audited together.

| Part | Requirements | Depends on |
|---|---|---|
| Host service: engine, lock rules, pipes, health runs | H1–H3, protocol, the host side of T17 | — |
| Drive facts: size, counting, paths, holders, files to check, edit anyway | H4–H6, F1–F3, F5 | — |
| Host, second round: quiet locking, files that stay open, careful repair, news for a tray that comes later | H2, H3, H7, T17 | first round |
| Tray 1, skeleton and proofs: one instance, icon, `hello` on both pipes with the check of the other end, one window, a control that draws secrets, UI Automation driving icon and window | T1, T2, T14 | protocol |
| Tray 2, every day: vaults, unlock, lock, facts, notifications, settings, command line | T3, T5, T6, T10–T13, T15, T16 | tray 1 |
| Tray 3, now and then: create, files to check, edit anyway, check a vault, help | T4, T8, T9, T15, T17, T20 | tray 1 |
| Host, third round: the key made and kept, vault files put back, commands that go | H8, the host side of T5, T7, T19 | second round, the audit of the documents |
| Tray 4, simpler: the menu, create in one step, opening by itself, save the key; the windows for passwords, recovery, finding a file and the shortcuts removed | T2, T4, T5, T7, T12, T13, T17, T19 | tray 1 to 3, the protocol of the third round |
| Cache trimmer (outside this repository) | S4 | name of the object |
| Checks with the real programs: `tools/host-e2e.py`, `tools/tray-e2e` (UI Automation), comparison with `docs/originals.md` | all | all |
