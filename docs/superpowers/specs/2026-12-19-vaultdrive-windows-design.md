# VaultDrive — Windows encrypted drive over a synced cloud folder (design)

Date: 2026-12-19, revised 2026-12-21 after the pre-implementation audit (issues #1–#15). Status: draft, follow-up audit round. "VaultDrive" is a working name.

## Intent and why

The owner pays a commercial end-to-end-encrypted cloud service only for its encryption, while already holding ample Google Drive storage. He wants the same guarantee on Google Drive — the provider never sees file contents or names — with his own tool. His rule for new Windows desktop tools: Rust backend, native WPF (.NET) frontend; no web-rendered UI.

Contents to protect, under 1 TB in total: current and old documentation, old source-code projects, personal media.

Day to day on Windows the owner needs exactly one thing: **a responsive mapped drive letter** showing the decrypted files.

Android comes later (separate design). Until then the stock Cryptomator Android app is the phone client, which is why vault compatibility is a hard rule.

## Goals

1. Unlock an encrypted vault and expose it as a drive letter in Explorer; read/write like a normal disk, responsive (see Responsiveness).
2. Vault on disk is **Cryptomator vault format 8**, compatible both ways (see Compatibility).
3. Vault lives in a folder inside My Drive on the owner's existing **Google Drive for Desktop streaming drive** (owner decision 2026-12-21, after Stage 0 ruled out mirror mode). Drive for Desktop's content cache, trimmed by the owner's existing cache-trim tool, is the only on-disk cache. VaultDrive never talks to Google; it only reads/writes the encrypted folder through the streaming drive.
4. WPF tray app over a headless Rust host, as small as an icon with a menu: create a vault, open and lock it, a key made by the program and kept by Windows, a copy of that key for the owner's password manager; open from sign-in to sign-out.
5. A standalone migration helper copies the contents of an existing folder (the old provider's drive) into any mounted vault drive, verified.
6. The Rust vault core is a separate library, reusable by the later Android app.

## Non-goals (v1)

- Talking to the Google Drive API, sharing links, version history UI, web access.
- Android app (later; core must be reusable).
- Windows Hello unlock (later).
- Multiple concurrent vaults (nice to have).
- Scheduled backups (a plain folder copy of the encrypted vault works).
- A recycle bin on the vault drive: deletes on the drive are permanent, as in official Cryptomator. Google Drive's own trash keeps the deleted ciphertext for 30 days (#A17).

## Anti-goals (failure even if it works)

- A vault that official Cryptomator cannot open, any custom/"improved" format, or a silent migration of an existing vault.
- Decrypted file contents or a master key written to disk by VaultDrive; the vault's password anywhere but in the Windows Credential Manager (H8).
- Data loss or corruption from sync interplay.
- Any migration step that deletes or modifies the source.
- A web-rendered UI.
- A sluggish drive.

## Approaches considered

1. **Shared Rust core, WPF on Windows, Kotlin on Android calling the same core** — CHOSEN by owner.
2. Rust+WPF on Windows, fork the official Android app — two crypto code bases.
3. Rust+WPF on Windows only, stock Cryptomator on the phone — no tailored phone experience.

Rejected: forking Cryptomator desktop (Java/JavaFX, violates the Rust+WPF rule); VeraCrypt-style single container (whole-container resync, two-writer corruption, no Android).

## Architecture

- **`vaultdrive-core` (Rust library)** — based on the `cryptomator-core` crate of `rfoerthe/cryptomator-cli` (a file-by-file port of cryptofs/cryptolib with in-place chunk I/O, conflict resolver, synchronous std API, RustCrypto only). Chosen over `oxcrypt`, whose mount rewrites whole files from memory on release and has no conflict handling (#5). Work: port the Unix-only spots to Windows, bring it up to cryptofs 2.13 (including the per-open-file guard of cryptofs #377/#381/#382), keep an `UPSTREAM.md` per module recording the cryptofs/cryptolib version and fixes ported (#15).
- **Storage boundary (#14):** the core reaches ciphertext only through a storage trait (local filesystem now; Drive API or Android SAF later). No Windows, WinFsp or async runtime code in the core.
- **`vaultdrive-host` (Rust, headless process)** — owns the WinFsp mount (`winfsp-rs`), the keys, caches, watcher and auto-lock. A UI crash or update never drops a drive with open files; keys never enter the managed process.
- **`VaultDrive` tray (WPF/.NET)** — talks to the host over a named pipe restricted to the current user; the host creates the pipe as its first instance and rejects remote clients, so no other program can answer under that name (A20). The password is passed as bytes in a pinned buffer, sent once and zeroed; never held in a managed `string` (#8).
- **`vaultdrive-migrate` (standalone CLI)** — needs only a source folder and a target drive letter; works against VaultDrive's mount or official Cryptomator's (#11).

## Compatibility (#7, #9)

- Creation parameters are pinned to official defaults: cipher combo `SIV_GCM`, JWT `HS256`, `kid` `masterkeyfile:masterkey.cryptomator`, scrypt cost 32768 / block size 8, shortening threshold decided by Stage 0 (default 220).
- Read direction: the format-8 fixtures of cryptomator-cli (eight usable; generated with cryptofs 2.10.0) plus one vault written by a port of Cryptomator for Android's own write path (3.2.0; owner decision 2026-12-23: its source is the reference, no app download). One file uploaded by the real app is read before the Stage 8 bulk copy.
- Write direction (release gate): a VaultDrive-written vault, after a scripted workload, is opened by real cryptofs (Java) and every file hash-checked; Cryptomator's health check must report clean.
- Names: encryption uses the exact NFC string. Files stored under a name that is not NFC (the Android app does not normalise) are found through the per-directory index and stay openable. Lookups on the drive are case-insensitive through a per-directory in-memory index; case-only twins and names Windows cannot represent (created e.g. by the phone) are shown under a reversible display alias and never renamed on disk; a write to an aliased entry is refused with a clear error.
- Sync conflicts: an exact port of cryptofs `C9rConflictResolver` (#3) — move onto the canonical name if it is free; drop identical directory/symlink conflict copies; otherwise rename on disk to base + the sync client's own conflict suffix (max half the available length) + extension, falling back to ` (1)`…` (9)`. One test per case, using the same inputs as the Java tests.

## Write safety (#1)

VaultDrive cannot stop the sync client from reading a file between two chunk writes. Requirements are therefore stated as testable invariants:

- Headers are written once per file and never rewritten in place except on create; no header ever fails authentication.
- Chunks are written whole; at most the chunk in flight at the moment of a crash fails authentication.
- File size and content are consistent and flushed (`FlushFileBuffers`) on the last close of a file. Until then — and after a crash during writing — **the file open for writing may be a mix of old and new chunks or have the wrong length**; format 8 cannot detect this, exactly as in official Cryptomator (#16).
- The host keeps a local list (no names in clear: ciphertext paths only, on the vault's disk) of files open for writing; after an unclean stop the tray names those files so the owner can check them.
- New files are written under a temporary ciphertext name that official clients ignore and renamed to the real name on first close, so a partially created file never appears under its real name. Cases: if the real name appeared meanwhile (e.g. synced from the phone), the temporary file is never renamed over it but resolved like a sync conflict (conflict resolver naming); temporary files left by a crash are found at unlock, listed by the tray, and kept until the owner decides; how the sync client treats a rename during upload is measured in Stage 0.
- Tests: kill the host mid-write and power-cut (VM hard reset) mid-write; after restart all other files and the directory structure are untouched, no header fails, at most the in-flight chunk fails, the file being written is listed for checking, and the vault passes the health check.

## Live changes and conflicts (#4)

Danger case: the sync client replaces a file that is open on the PC.
- Per-open-file guard: each open handle records the ciphertext file identity and header; on every I/O it detects replacement and fails that handle's I/O cleanly instead of mixing old and new. Reads may rely on a check that is at most 20 ms old and that no report of a change came after; opening and saving always check. Both are recorded when a program opens the file for its contents, not at its first read.
- A new file is only saved into the folder it was made in: that folder is asked for right before the file gets its name. For the folders above it, and when the file is made, an answer that is at most 1 s old and that no report of a change came after will do. Folders are made, and things moved, only after asking for the whole way.
- Directory watcher on the ciphertext tree invalidates the in-memory caches and sends WinFsp change notifications so Explorer refreshes. Watcher overflow triggers a full cache flush.
- Caches also expire on their own (backstop), and WinFsp kernel info timeouts are finite.
- A directory that arrives in pieces (missing `dir.c9r` or contents) is hidden and retried, never shown as empty or errored permanently. It is reported as broken only if it is still like that a minute later.

### Beacons (owner request, 2026-12-27)

"you are the one implementing the whole infra [...] you could perfectly implement a locking beacon file (.lock) to handle all the actions". Devices that run VaultDrive do not have to guess from sizes, times and file ids what another one did: it tells them.

- Each unlocked vault has a beacon of its own, `beacons/<random id>.lock` beside `d`, encrypted like a file of the vault. Only its owner writes it, always over the same file, so a sync client has no conflicts to resolve. A read-only drive writes none.
- **Changes.** It lists what was created, written, resized, renamed, deleted or given another time, numbered, for 15 minutes. Whoever reads it takes these nodes for changed, whatever they look like, has them read again and tells programs. Many changes are summed up by folder, and a reader that missed some takes everything it remembers for changed: too much may be told, never too little. What counts is what reached the storage, noted where it is written, not what an operation reported in the end.
- **The beacon may come first.** It names the last bytes that were written to a file. Until they are there the reader goes on looking, every 5 seconds at first and every 5 minutes later, for a day at most, and tells programs again when they are. What has no such bytes (a new size or time, a folder that sums up many changes) is told again after 1 and 10 minutes and 1, 4 and 24 hours.
- **Lock.** It lists the files that are open for writing for longer than 5 seconds. On other devices these cannot be opened for writing, replaced, renamed or deleted; programs get the usual "in use by another process" and can open them for reading. If two devices opened the same file before they heard of each other, one of them, always the same, may go on: this is asked before each save, but not in the middle of one, which would leave neither the old nor the new file. A save belongs to the open handle that makes it and ends when that handle has everything written out or is closed; another handle of the same file neither shares it nor ends it. Deleting and renaming are asked again at the moment they are done. The drive appears after the beacons that are there were read, or after 3 seconds.
- **It is never in the way.** The lock ends when the file is closed, the vault is locked, or the same device opens the vault again after a crash; at the latest 10 minutes after the last word of its device, which repeats it every 5 minutes. The time a beacon needed to arrive counts, and a device whose clock is more than 10 minutes slow locks nothing. A beacon that is damaged, half there or missing locks nothing; if it comes back, its lock lasts as long as it would have. Beacons nobody wrote to for 30 days are removed.
- **It replaces nothing.** A beacon travels through the cloud and takes seconds, and the Cryptomator apps neither write nor read one. The guard of open files, the comparison before each save and the conflict copies keep working without it.
- The in-use markers of Cryptomator (`.c9u`) need its paid Hub and say only that a file is open. Times and limits are taken from there; the files themselves are ignored, as before.

## Tray and host service (Stage 6)

Owner's words for this part: "I need something like TrueCrypt but with a modern take", "For day to day on Windows I just need a responsive mapped unit drive." On 30 December 2026: "the tray client can be something as simple in design as the tailscale manager context menu. We only ready need it to create/manage vaults"; on the windows to create a vault, change the password, use the recovery key, check and repair, and find a file: "This is probably what I would simplify, we could probably create a vault with a random hash saved in my windows credentials vault without any input from my side"; "I use Proton Pass to handle my credentials, it could probably just be saved there as backup"; and on locking the vault together with Windows: "Can that feature be disabled? I don't think I need that much, as long as the traffic goes encripted back and from Google Drive, like [the service he uses now] and many other services, I just need native integration". So the vault protects from the cloud provider, not from whoever sits at the signed-in computer: the drive is simply there while Windows is, and what is only needed for more than that is off or left out. What TrueCrypt and Cryptomator offer is listed row by row in [`docs/originals.md`](../../originals.md), each row with its requirement here or the reason it is left out. How programs talk to the host is in [`docs/protocol.md`](../../protocol.md).

**Host**
- H1 `vaultdrive-host serve` offers the two pipes of the protocol; `mount` stays for tests and scripts and goes the same way inside, with the same rules for locking by itself (H2).
- H2 Locking by itself: at the end of the Windows session, and for the trimmer (S4). Everything else is a choice that is off at first: when nothing used the drive for the chosen minutes, when the computer goes to sleep, when the workstation is locked, when the screen saver starts. Open windows and files that are merely open for reading do not hold it up.
  - *Quiet.* A lock by itself waits until the drive was quiet for 30 seconds: nothing open for writing, nothing unsaved, nothing read or written. Reading means the contents of files; listings and attributes, which an open Explorer window or an editor asks for every few seconds, do not count. A copy, an import or a film goes on behind a locked screen; a job of many files is not cut between two of them.
  - *Files that stay open.* A program that keeps a file open for writing, such as an office program, holds the lock back, because locking could cost what only that program has in memory. The user can choose to have it locked all the same when everything is saved and nothing was read or written for a chosen number of minutes (default never).
  - *Sleep.* What can be written out is written out first, always. If the user chose to lock with sleep, the vault is locked before the computer sleeps if nothing is open for writing and nothing is unsaved, whatever was read or written a moment ago; else after waking, once the drive is quiet.
  - *End of the Windows session.* Windows is told that a file is being written; programs get up to 2 seconds to finish, then everything is saved and the vault locked by force.
  - The user is told when a vault waits, and why it was locked.
- H3 The named object of S4 exists while a vault is unlocked, while one is checked or repaired, and while key files are written. It goes with the lock.
- H4 The drive's size: total is the real size of the vault plus the free space of the drive below, free is that free space. Until the vault is counted for the first time, the drive below is reported. Counting only lists folders, runs in the background with low priority, never delays a program, and follows changes without counting everything again.
- H5 Files that were open for writing at an unclean stop, and temporary files left behind, are given with their real names where these can still be found. For this the write list keeps the encrypted path of the file, the place it was going to have, and the folders above it: still nothing in clear.
- H6 The user may edit a file that another device has open anyway (see the beacons).
- H7 Nothing is said to nobody: how a vault was last locked, with the names of the files to check, and the problems since then are kept in memory until a tray has said that it told them; what it told is not told again when it connects anew, and nothing is left out if there is more than one message can hold. If the tray goes without saying goodbye while a vault is unlocked, the host starts it again, at most once in 10 minutes. With everything locked it is not started again; the news wait until the user starts it, and the help says so.
- H8 The key of a vault.
  - *Made by the program.* A new vault gets a random password of 30 characters (150 bits, no characters that look alike, in groups of five), from Windows' random numbers. For the format it is a password like any other, so the official apps open the vault with it. The longest encrypted name is always 220, the official default.
  - *Kept by Windows.* The host keeps it in the Windows Credential Manager, for this user on this computer only (it does not roam). Only the host reads it. It is in no other file, log or setting. Whoever is signed in as the user, and every program that runs as the user, can open the vault; that is accepted, as such a program could read the open drive as well.
  - *Whose key it is.* An entry belongs to the vault, not to its folder: it is named by the id inside `vault.cryptomator` (`jti`), which moves with the vault. Creating makes a new id first, writes the entry under it, reads it back, and only then makes the vault; `vault.cryptomator` is written last and makes it a vault. Only if that certainly did not happen is the new entry removed; if it did, or nobody can tell (an answer that was lost, a crash), the entry stays and the vault is one to be finished. No other entry is touched. A vault at a path that another one had before is another vault. The path only helps to find the id while `vault.cryptomator` is missing.
  - *A copy outside this computer.* The saved copy is one text: the key, the recovery key in words, and the format. A new vault is not opened before the user has copied it and said that he saved it. Whether he did is his word; the copy can be had again from the menu as long as this Windows is there. An unfinished vault stays one across restarts ("Finish the new vault" in the menu), and until then the entry cannot be forgotten. Pasting it back as a proof was taken out as too much (owner, 30 December 2026): the tray confirms to the host with `prove_copy` and the text it has shown.
  - *A vault from elsewhere*, or on a new computer: its password, or the saved copy, is asked for once and kept when it was right. The user has shown that he has it, so no other proof is asked for. If a kept one is refused, because the password was changed elsewhere, it is asked for again; the old entry stays until the new one was right. If Windows does not keep it (switched off, or a password longer than an entry holds, 2560 bytes), the vault opens all the same, the tray says so, and it is asked for each time.
  - *Lost vault files.* VaultDrive repairs none of them. If `vault.cryptomator` or `masterkey.cryptomator` is missing while the folder is there, the tray waits as in T3 and then says which one is missing, that it may still be on its way, that the cloud's bin may have it, and that the official app makes it anew from the saved copy (the help has the steps).

**Tray**
- T1 One instance per Windows session, starting with Windows if the user wants (default on, asked at the first start). It starts the host, connects again if it finds one, and starts it anew if it ended. If the user ends the tray while a vault is unlocked it asks whether to lock (or locks without asking, if chosen), but not when Windows ends the session, where H2 applies; a host of another version is told to lock and end when the user agrees, and is replaced; the drive never goes without the user having chosen that.
- T2 The tray icon shows locked, unlocked and "look here" by shape, not only by colour. A click on it, left or right, opens the menu, which is the program for every day: each vault with its state and drive and with open, lock or unlock; something to look at, if there is (files to check, a problem); new vault, add a vault; copy the key; settings; quit. A double click opens the drive. The window opens only when something in the menu asks for it.
- T3 Vaults it knows are remembered with folder, name, drive letter, read-only and whether it opens by itself (T5); name and order can be changed and entries removed, which never touches the vault; the user can choose that nothing is remembered. A vault that is not where it was: the tray looks for it again by itself for 5 minutes, saying that it waits for the cloud drive, as that comes up late after sign-in, after waking and after the cache was trimmed; then: look again, give its new place, or remove it. It is opened by itself only when the folder is there. Dropping a vault folder or its `vault.cryptomator` on the window adds it; anything else dropped is explained.
- T4 Create: Windows' own save dialog, opened in the cloud drive's folder if there is one, with the name `.vault` filled in; nothing else is asked, and there is no window of our own for it (owner, 30 December 2026). The vault gets a new folder of its own with that name, nothing that exists is encrypted, changed or replaced; a vault folder whose name starts with a dot is marked as hidden, so that file managers do not show it and nobody deletes it by mistake; choosing a folder in the program shows hidden ones. Then the prompt of T7 comes up, and after it the vault opens.
- T5 A vault opens by itself, without a question.
  - *Which.* One vault, as one can be open at a time: the one marked for it in the list (the first one made or added is). `--unlock` without a folder takes the same one.
  - *When.* After sign-in, as soon as its folder is there, and when the cloud drive is back after it went away under an open vault or was worked on (S4): then the one that was open, whichever it is, with the letter and the way (read-only or not) it had, even if another one is marked for sign-in. This can be switched off. After any other lock, one that the user chose in H2 too, it opens with a click and without a password.
  - *When not.* A vault that the user locked himself stays locked until the next sign-in or until he opens it, also if tray or host start again meanwhile; locking or quitting while the cloud drive is away or worked on counts too and takes back that the vault opens again. If he chose to lock with the workstation, nothing opens by itself while that is locked.
  - *How.* Drive letter or the first free one, and read-only if wanted, are kept per vault. Only where no password is kept or it is refused, a window asks for it, or for the saved copy (a warning when Caps Lock is on, a button to see what was typed while it is held, pasting allowed); when opening by itself, that is a notification and "look here", not a window. The drive opens in Explorer after a click, not when the vault opened by itself.
- T6 Lock: at once if nothing is being written or was a moment ago; otherwise it names the programs and offers to lock when they are done, to wait, or to lock now with a warning that changes may be lost.
- T7 Save the key: a small prompt that says in a sentence why (without this copy nobody opens the vault once this Windows is gone, and it does not belong into the cloud that holds the vault), with a button that copies the saved copy of H8 (kept out of Windows' clipboard history and cloud clipboard, and removed after a minute) and "I have saved it", which can be chosen once it was copied. Nothing has to be pasted back (owner, 30 December 2026). It comes up after creating and can be opened from the menu at any time.
- T8 After an unclean stop: the files to check and what was left behind, a file that was open for writing with open and "it is fine"; a leftover, which is not a file on the drive yet, with recover, which stores it as a file of its own beside the other and then can open it, and delete (asked again, as it cannot be undone).
- T9 A program refused because another device has the file open: a notification that names the file; a click on it opens a small window with "edit anyway" and what that means.
- T10 Notifications when a vault was locked and why, when the storage went away, the names of the files that were not saved while their programs may still have them, and for conflict copies and failed saves, with a list of the latest events in the window that can be filtered and cleared. No notification repeats itself.
- T11 For an unlocked vault: drive, folder, real and stored size, number of files, free space, whether read-only, cipher, speed of reading and writing now, what was read and written since unlocking, and how much of it came from memory.
- T12 Settings: start with Windows, open a vault by itself (T5), lock rules (H2), notifications, light, dark or as Windows, end when the last vault is locked, a diagnostic log without names (default off) with a button to its folder, and shortcut keys that work everywhere, none set at first: show the window, unlock, lock, lock by force, lock by force and quit, with a sound or a notification when it is done and a message if another program has the key. The place of the window is remembered. Kept in one file in local application data, without any secret.
- T13 `--unlock "<folder>"` and `--check "<folder>"` as in the protocol, `--lock` (`--force`), `--create`, `--quit`, with `--drive`, `--read-only` and `--open` for `--unlock`, all handed to the tray that runs; `--version` and `--help` also write to the output if it leads somewhere; and the program's registration under App Paths, so that other programs find it.
- T14 A password is never a `string`: the box hands its characters to a pinned buffer that is wiped after sending, and what was typed, like the recovery key, is drawn from there by a control of our own. The one exception is reading the recovery key to a screen reader when the user asks for it. Windows with a password or a recovery key are kept out of screenshots and screen sharing.
- T15 Everything works with the keyboard (in the window Ctrl+N new, Ctrl+O add, Del or Backspace remove, F5 look again, Ctrl+W close) and a screen reader, at 100 to 300 % scaling and in Windows' high contrast; every state has a word or a shape beside its colour.
- T16 English texts, all in one resource file; a further resource file beside the program is taken as another language, to be chosen in the settings; one that is written from right to left turns the windows with it.
- T17 Check a vault: only when the user asks for it, from the vault's entry in the window, or after a problem that a check can explain, whose notification offers it. The checks of the core run with progress and a way to stop; results by severity; a report can be saved, with a warning that it has encrypted paths. No password is asked for if one is kept. A check that only looks ends when it is through, stopped, or the vault is locked, and keeps no key after that. Repair of one or of all of a kind, where the core can, is a new run on the locked vault, after a note that all devices must have finished syncing: the user chooses from what this new look finds, not from the earlier list. What changed in the last 10 minutes, or since the check began, is left alone and named.
- T18 Finding a file's encrypted one has no window (owner, 30 December 2026). The status pipe answers it for file managers.
- T19 Forget a key: removing a vault from the list keeps its key. "Forget the key" is a choice of its own there, only for a vault whose saved copy the user has confirmed (H8), and asks for the saved copy or the password once more before it removes the entry. The key in the host's memory is wiped with every lock.
- T20 About and help: version, licences, project page; a short help in the program, with how to share a vault, how to keep a folder offline (S6) and whether programs run as administrator see the drive; and a look for a newer version on request or once a day if chosen (default off).

## Locking (#12)

- Only open **write** handles or unflushed data block a lock. Read handles and Explorer windows do not.
- With writes pending, the tray warns and locks when they finish; a lock by itself waits for them (H2).
- VaultDrive does not change passwords (owner, 30 December 2026); the official apps can. That re-wraps the same master key: old revisions of `masterkey.cryptomator` in the cloud (Drive keeps file versions) still open with the old password. A key that got out therefore means a new vault (#8).

## Plaintext leakage scope (#8)

- VaultDrive itself writes no plaintext to disk, and no key except the vault's password in the Windows Credential Manager, which Windows encrypts for the user (H8); keys are zeroized on lock.
- Windows Search indexing is suppressed for the vault volume.
- Explorer's thumbnail cache is central and per-user; there is no per-volume switch. v1 documents this; turning thumbnails off is a user-wide choice left to the owner.
- Other apps' copies (Office autosave, %TEMP%, Recent lists) and pagefile/hiberfil are out of scope for v1 and documented.

## Antivirus (owner instruction, 2026-12-21)

Before the bulk copy, create the AV exclusion the copy needs, through the elevation gate, after naming it to the owner:
- The ciphertext vault folder — scanning encrypted blobs finds nothing and slows every chunk write. It already covers the host's ciphertext I/O.
A `vaultdrive-host` process exclusion, and an exclusion for the decrypted vault drive, are added only if Stage 3/4 measurements show the scan makes the drive unresponsive; each is then proposed separately (A19). Note: an excluded vault folder is a place where any program could leave an unscanned file that then syncs; the vault folder holds only ciphertext written by Cryptomator-format clients.

## Responsiveness (#13)

Risks to manage: kernel-to-user round trips per call, scrypt or key derivation on any hot path, decrypting names per directory listing, cold directory-ID lookups across deep paths, AV scanning, Drive for Desktop holding files open, shortened (`.c9s`) names needing an extra read, large-directory enumeration without paging.

Thresholds (measured against the same tree in a plain folder on the same streaming drive, warm cache — see S5; first-open downloads reported separately): listing a 500-entry directory ≤ 2× plain and ≤ 150 ms; opening a 1 MB document ≤ 2× plain; sequential read of a large file ≥ 50% of plain throughput; cold mount of the full migrated vault ≤ 5 s to a listable root. Stage 3 may revise the numbers once with measurements, recorded here.

Revision (Stage 3, 2026-12-25): "opening a 1 MB document ≤ 2× plain" holds for a document the virus scanner has seen on the drive; the first opening after a mount has a limit of its own, 50 ms. Measured: the first opening of any file, large or small, takes 5 to 7 ms longer, on a local disk as on the streaming drive, and the next one 0.2 ms. The drive reads nothing when a file is opened, so this is attributed to the scanner's look at a new file; the plain files it was compared with had been scanned when they were written. It does not make the drive unresponsive, so no exclusion is proposed for it.

## Google Drive for Desktop (Stage 0, #17)

Measured on 2026-12-21 with Drive for Desktop 135.0.1 (Windows 11), throwaway Cryptomator-shaped data in My Drive; results in `docs/stage0/`.

- **Mirror mode is not usable on the owner's machine.** Mirror mode copies all of My Drive locally; My Drive already holds ~1.3 TB and the PC's data disk has ~0.6 TB free. *(Superseded the earlier mirror-mode assumption; see the decision below.)*
- **"Folders from my computer" sync is not usable.** Such folders land under Drive's "Computers" section, which Cryptomator Android cannot open (cryptomator/android #363, open). The vault must live inside My Drive.
- **Streaming mode (the owner's current setup)** exposes My Drive as a virtual drive with a local content cache. Measured against a plain local NTFS folder (500 × 4 KiB files, 64 MiB file in 32 KiB chunks):

| Operation | Local NTFS | Drive (streaming) |
|---|---|---|
| create 500 files | 0.6 s | 6.6 s |
| list 500 entries (cold / warm) | 5 / 1 ms | 18 / 12 ms |
| 50 reads of a 4 KiB file | 3 ms | 85 ms |
| write 64 MiB | 60 ms | 692 ms |
| read 64 MiB (cached) | 15 ms | 475 ms |
| in-place 32 KiB chunk overwrite | 4 ms | 4 ms |

- **Paths:** ciphertext paths of 261 characters below the vault root (≈290 absolute) are created and uploaded intact, with and without the `\?\` prefix. The default shortening threshold 220 stays.
- **Placeholders:** files on the streaming drive report plain `Normal` attributes; whether content is cached cannot be read from attributes. The "refuse to unlock a vault that is not fully local" rule cannot be implemented on a streaming drive (see decision below).
- **Exclusive opens:** an exclusive (share-none) open of a just-written file succeeds; no sharing violation from the sync client observed.
- **Files open for writing are uploaded mid-write:** a file flushed at 32 MiB and held open was uploaded at 32 MiB ~10 s later; after close, the final 64 MiB was uploaded ~8 s later as a new revision. Confirms the Write-safety rule that a file open for writing can reach the cloud in a mixed state; Drive keeps the earlier revision.
- **Rename during upload:** a 256 MiB file renamed 1.5 s after writing ends in the cloud once, under the new name, full size, no orphan. The temporary-name-then-rename rule is safe with this client.
- **Same-name files from the cloud (phone case):** a second file with the same name created in the cloud appears locally as `name (1).ext` while both keep the same name in the cloud. A local rename of the `(1)` entry is propagated to the cloud. So: the PC side sees a conflict copy whose suffix ` (1)` sits between the ciphertext base and `.c9r`, which is the shape `C9rConflictResolver` handles; the phone sees two identical names until a desktop client resolves the conflict.

### Decision: streaming mode with the owner's cache trimmer (owner, 2026-12-21)

The vault lives in a folder inside My Drive on the streaming drive the owner already uses. Content not in Drive's cache downloads on first open; the cache is large (hundreds of GB) and the owner's cache-trim tool keeps it bounded.

**The owner's cache-trim tool** (a separate tool on the same machine) runs on workstation lock, at most once per cooldown, only when Drive for Desktop is idle and has no pending operations. It evicts clean, unpinned cache files not used for N days (configurable), and to do so it **stops Drive for Desktop (process tree), edits the cache database and relaunches it; the streaming drive disappears for roughly 30 seconds**. Pinned ("available offline") files and items with pending uploads are never evicted.

Rules that follow (replace the earlier mirror-mode assumptions):
- **S1 Location.** The vault is a folder inside My Drive on the streaming drive. No local mirror; no VaultDrive disk cache.
- **S2 Unlock guard.** The "fully local" guard is dropped (cache state is not observable through file attributes). At unlock the host checks that the vault root files (`vault.cryptomator`, `masterkey.cryptomator`, root `d/` folder) are readable and refuses otherwise.
- **S3 Storage can vanish.** The host survives the streaming drive disappearing at any time (trimmer, Drive restart, sign-out): any I/O failure of the backing store triggers a forced lock — keys zeroized, all ciphertext handles closed, the open-for-writing list kept — and the tray tells the owner which files to check. No crash, no retry storm.
- **S4 Coexistence with the trimmer.** The vault is open whenever Windows is, so the trimmer has to ask for its minute. It holds the session-local named object `Local\VaultDrive.StorageBusy` from its wish until Drive for Desktop is back. The host sees it, locks as soon as the drive was quiet for 30 seconds (H2: a copy or a film goes on, a file open for writing holds it back) and opens the same vault in the same way when the object is gone (T5). If the trimmer gives up before the vault was locked, the host drops that wish with it. While a vault is open, or made, checked or repaired, the host holds `Local\VaultDrive.VaultUnlocked`; the trimmer stops nothing before that is gone, and if it is still there after 5 minutes it lets its own go, logs that and skips the run. The host takes its object before it looks for the trimmer's, and answers `STORAGE_BUSY` if that is there: neither can begin in a gap. An object of a program that crashed goes with it.
- **S5 Responsiveness baseline.** The thresholds in "Responsiveness" are measured against a plain folder on the same streaming drive with warm cache, not local NTFS. First-open downloads are measured and reported separately, not held to those thresholds.
- **S6 Keep offline.** Folders the owner must have without a connection (e.g. travel documents) can be pinned "available offline" in Drive for Desktop, which the trimmer never evicts. v1 documents how to find the ciphertext folder for a cleartext folder; a tray action for it is a later feature.
- **S7 Migration and the cache disk.** Uploads are staged in Drive's cache until sent. The migration helper pauses when free space on the cache disk falls below a reserve (default 50 GB) or pending uploads exceed a ceiling, and resumes when both recover; it never fills the disk.

## Migration helper (#2, #10, #11)

- Copies only. It never deletes, moves or modifies anything in the source.
- Preconditions: source fully present locally (no placeholders; every folder the old client excluded from sync is listed and resolved); file count and total size compared with the old provider's own totals; free space on Drive's cache disk kept above the reserve throughout (S7), with the upload paced accordingly; AV exclusions in place.
- Dry run first: a report of detected projects, every exclusion and every source entry, reviewed by the owner before anything is written.
- Projects: detected by markers (`.git`, `Cargo.toml`, `*.sln`/`*.csproj`, `package.json`, `build.gradle*`, …). The outermost marker folder is the project; nested markers do not create separate zips. A folder is excluded only if its matching marker sits in its parent folder (`node_modules` with `package.json`, `target` with `Cargo.toml`, `bin`/`obj` with a .NET project, `build`/`.gradle` with Gradle) **and** it contains no git-tracked file. When git cannot tell (git missing, repository refused or damaged), the folder is kept and listed for the owner's decision, never treated as "no tracked files" (#10).
- Links/junctions are recorded, not followed. Modification times are preserved for plain files and inside zips, and verified.
- Zips: Zip64, UTF-8 names, streamed directly onto the target vault drive (no plaintext staging anywhere else); a zip left incomplete by a crash is detected by the manifest check and rewritten (#10).
- Every source entry ends in exactly one bucket: copied, zipped, excluded (with reason) or failed. Source changes during the run are detected (size/mtime recheck) and reported.
- Verification, all from ciphertext: after lock + unlock, every manifest entry is hash-checked through the mount (plain files directly, zipped files inside their zip); then the same manifest check through official Cryptomator's mount plus its health check; then upload confirmed by reading a sample (and the totals) from a second device through the cloud.
- Upload: Google caps uploads at about 750 GB per user per day, so ~1 TB takes at least two days; plan accordingly.

## Stages (each a GitHub issue)

0. Measure Drive for Desktop on a throwaway vault (mode, paths, placeholders, I/O cost, rename during upload); fix this spec (threshold, paths, placeholder guard).
1. `vaultdrive-core`: port to Windows, storage trait, cryptofs 2.11–2.13 fixes, read and write compatibility gates, conflict resolver.
2. `vaultdrive-migrate`: dry run, owner review, copy/zip, manifest, verification through any mount.
3. Read-only WinFsp mount in `vaultdrive-host`; responsiveness measurements.
4. Read/write mount; write-safety tests (kill, power cut); write-direction interop gate.
5. Live changes: guard, watcher, notifications, expiry, partial directories; tested with the real sync client and the phone.
6. WPF tray + host pipe protocol: create, open and lock vaults, the key kept by Windows, auto-lock.
7. Leak suppression, packaging, WinFsp prerequisite.
8. Migration of the owner's data (writer chosen by the owner: VaultDrive or official Cryptomator), verified as above; source kept until the owner retires it.

## Left to the builder

- Cache design details, tray UX details, drive-letter UX.
- Packaging/installation of the app and the WinFsp prerequisite.

## Open points for the owner

- Migration writer and timing — deferred by the owner to shortly before the old subscription renews.
