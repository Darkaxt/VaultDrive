# VaultDrive — staged plan and reconciliation ledger

Spec (authoritative): [docs/superpowers/specs/2026-12-19-vaultdrive-windows-design.md](superpowers/specs/2026-12-19-vaultdrive-windows-design.md).
Stages are GitHub issues #17–#25 (label `stage`). One ACTIVE stage at a time.

Design audit: AUTHORIZE at 7424000 (request vaultdrive-1797882572506); remaining findings fixed in 10149ef (#10, #16).

| Stage | Issue | Status |
|---|---|---|
| 0 Measure Drive for Desktop | #17 | COMPLETE |
| 1 vaultdrive-core | #18 | planned |
| 2 vaultdrive-migrate | #19 | planned |
| 3 Read-only mount | #20 | planned |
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
