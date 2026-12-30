# Host protocol, version 1

How other programs talk to `vaultdrive-host`. Part of the [specification](superpowers/specs/2026-12-19-vaultdrive-windows-design.md), which wins where the two differ. It says what is required, not what is built; status lives in the stage issues.

## Processes and pipes

`vaultdrive-host serve` runs once per user and Windows session, without a window. It holds the keys, the drive and the rules for locking. The tray starts it and shows what it says; if the tray ends or crashes, the drive stays, and a tray that starts later connects to the host that is there. The host ends when it is told to `quit`, or after a lock that had to be forced because the storage hangs: whatever hangs goes with the process, and so do the keys. One vault is unlocked at a time; the answers are lists so that this can change.

The host serves two named pipes, `<session>` being the number of the Windows session:

| Pipe | For | Carries secrets |
|---|---|---|
| `\\.\pipe\VaultDrive-status-<session>` | file managers and other programs | never |
| `\\.\pipe\VaultDrive-control-<session>` | the tray | yes, as raw bytes |

- P1. Both are created as the first instance, in byte mode, refusing remote clients, with an access list that names only the current user. If a pipe of that name exists already, the host reports it and ends: it never joins it.
- P2. Before the tray sends a secret it checks that the process at the other end (`GetNamedPipeServerProcessId`) runs the host program that belongs to this tray.
  A client of the status pipe should make sure in the same way that it talks to the host program found beside `VaultDrive.exe` ("The tray from another program").
- P3. Any number of clients may be connected. A client that does not read, sends nonsense or hangs holds up neither the drive nor another client: each has a queue of its own of at most 256 messages; when it is full the connection is closed.
- P4. No name from inside a vault, no password and no key goes to a log, to standard output or to a file. Error texts carry no names from the vault.

## Messages

One JSON object per line, UTF-8, ended by `\n`, at most 64 KiB; a list that does not fit is cut and the message has `"more": true` (`problems` keeps the newest). Times are UTC in RFC 3339 with seconds, sizes are bytes, paths are absolute Windows paths. Unknown fields are ignored; new fields and events may be added within a version.

- Request: `{"id": 7, "cmd": "lock", ...}`; `id` is a number the client chooses.
- Answer: `{"id": 7, "ok": true, ...}` or `{"id": 7, "ok": false, "error": "BUSY", "message": "...", ...}`. Requests of one connection are answered in any order.
- Event: `{"event": "mounted", ...}`, only after `subscribe`.

**Secrets** exist only on the control pipe. A message with `"secrets": [n1, n2]` is followed at once, after its `\n` and with nothing in between, by n1 + n2 raw bytes, each at most 4096: UTF-8 without an end mark. Both sides keep them only in memory that is wiped after use (in the tray a pinned `byte[]`, never a `string`), and they are never part of the JSON. On the status pipe `secrets` closes the connection.

The first request on a connection must be `hello`; anything else is refused with `HELLO_FIRST`.

```json
{"id": 1, "cmd": "hello", "protocol": 1}
{"id": 1, "ok": true, "protocol": 1, "version": "0.1.0", "host_pid": 4711}
```

The tray adds `"role": "tray"` on the control pipe, and sends `bye` before it ends on purpose (H7).

A client asking for a version the host does not speak gets `PROTOCOL` with `"supported": [1]`.

## Commands on both pipes

### `list`

```json
{"id": 2, "ok": true, "vaults": [{
  "vault": "9f1c2ab34d5e6f70", "folder": "X:\\Cloud\\Vault", "name": "Vault",
  "state": "unlocked", "drive": "V:", "volume_serial": 305419896,
  "read_only": false, "read_only_reason": null,
  "changes_delayed": false,
  "check_files": 0, "leftover_files": 0, "pending_writes": 0,
  "figures": {"real_bytes": 0, "stored_bytes": 0, "files": 0, "temp_files": 0, "temp_bytes": 0,
              "complete": false, "as_of": "2026-12-29T17:00:00Z"}
}]}
```

- `vault` is the id for other commands: stable for a folder, whatever way leads to it.
- `state`: `unlocking`, `unlocked`, `locking` (the drive is about to go), `waiting_to_lock` (locks once the drive was quiet for 30 seconds). A locked vault is not in the list.
- `read_only_reason`: `asked` or `null`.
- `check_files` counts files that were open for writing at an unclean stop, `leftover_files` temporary files found from before; `pending_writes` counts files open for writing or with unsaved data.
- `figures`: `real_bytes` is the sum of the sizes programs see, `stored_bytes` what the files take in the vault folder, `files` the regular files, `temp_*` the `.vdtmp` files. They come from listing the folder only, never from reading files. `complete` is false until everything was counted once. While something could not be listed it stays false.

### `subscribe`

Answers `{"ok": true}` and sends events from then on, first one `mounted` for each vault that is unlocked, so that nothing falls between asking and listening.

| Event | When | Fields |
|---|---|---|
| `mounted` | the drive is there | `item`: the vault as in `list` |
| `locking` | before the drive letter goes | `vault`, `drive`, `why` |
| `locked` | the drive is gone and the keys are wiped | `vault`, `drive`, `why`, `check_files`, `unsaved` (true if changes may be lost); on the control pipe also `files`: the paths on the drive of those that were not saved or still open for writing |
| `changed` | a state other than the figures changed | `item` |
| `figures` | the figures changed, at most once in 3 seconds | `vault`, `figures` |

`why`: `asked`, `idle`, `sleep`, `workstation_locked`, `screen_saver`, `session_end`, `storage_lost`, `quit`.

### `lock`

`{"cmd": "lock", "vault": "...", "mode": "if_free" | "when_free" | "force"}`; `if_free` without a mode.

- `if_free`: locks, or is refused with `BUSY` and changes nothing. Files open for writing, unsaved data and programs that wrote in the last 10 seconds count, as a copy of many files has gaps; open windows and files open for reading do not.
- `when_free`: as `if_free`; if refused, the vault becomes `waiting_to_lock` (quiet: nothing open for writing or unsaved, nothing written for 30 seconds; reading counts too when the lock rules asked, not when a program did) and the answer is `{"ok": true, "waiting": true, "holders": [...]}`. `{"cmd": "stay_unlocked", "vault": "..."}` takes it back.
- `force`: saves what can be saved, then locks. Only on the user's own decision.

`holders` lists what is known of the programs that have files open for writing or wrote in the last 10 seconds (30 for `when_free`), also if they have ended since: `[{"pid": 1234, "program": "WINWORD.EXE", "files": 2}]`. It may be empty.

The answer to a lock that happened comes when the drive is gone, with `check_files` and `unsaved` as in the event.

### `encrypted_path`, `real_path`

- `{"cmd": "encrypted_path", "vault": "...", "path": "V:\\Trips\\visa.pdf"}` → `{"ok": true, "known": true, "path": "<node in the vault folder>", "aliased": false}`. For a folder it is the folder that holds its contents, with the entry itself in `node`.
- `{"cmd": "real_path", "vault": "...", "path": "<something in the vault folder>"}` → the same with the path on the drive.
- `"known": false` is an answer, not an error: the file does not exist, or finding it would mean searching the whole vault. `aliased` says that the name on the drive is a stand-in for one Windows cannot show.

## Commands on the control pipe

| Command | Fields | Secrets in | Answer |
|---|---|---|---|
| `inspect` | `folder` | | `kind`: `vault`, `empty`, `not_a_vault`, `missing`, `not_supported` (with `reason`), `needs_restore` (a vault file is missing) |
| `create` | `folder` (missing or empty), `write_readme`, `max_name` (36 to 220, default 220) | password | secret: the recovery key, shown once; a folder whose name starts with a dot is marked as hidden, here and again at each `unlock` |
| `unlock` | `folder`, `drive` or `null` for the first free one from the end of the alphabet, `read_only`, `remember` | password, or none with `"remembered": true` | `item` when the drive is there |
| `change_password` | `folder` | old, new | |
| `show_recovery_key` | `folder` | password | secret: the recovery key |
| `reset_password` | `folder` | recovery key, new password | |
| `restore_files` | `folder`, `with`: `password` or `recovery_key`, `max_name` | password, or recovery key and new password | rebuilds a missing `vault.cryptomator` (either way) or `masterkey.cryptomator` (recovery key); `MAX_NAME_NEEDED` if no copy tells it and it was not given |
| `remembered` | | | `vaults`: `folder` of each vault whose key is kept |
| `forget` | `folder`, or none for all | | |
| `health_start` | `folder`, `fix` (default false) | password | `run`; events follow |
| `health_fix` | `run`, `items`: numbers from the results | | `fixed`, `failed`, `skipped`: numbers; skipped is what a new look no longer finds or what changed in the last 10 minutes or since the run began |
| `health_end` | `run` | | stops a run that goes on, and forgets its key |
| `stats` | `vault` | | since unlocking: `bytes_read`, `bytes_written`, `bytes_decrypted`, `bytes_encrypted`, `cache_accesses`, `cache_hits`; `cipher` |
| `log` | `on` | | `path` of the log; off at each start |
| `lock_rules` | `idle_minutes` (0 is never, else 1 to 1440), `on_sleep`, `on_workstation_lock`, `on_screen_saver`, `still_open_minutes` (0 is never), `forget_on_sleep`, `forget` (with every other lock by these rules) | | |
| `check_list` | `vault` | | `items`, below |
| `check_done` | `vault`, `item`, `action` | | `path` where `action` made a file |
| `edit_anyway` | `vault`, `file` | | |
| `problems` | `vault` | | `items`: what `problem` events said since unlocking, at most 200, with their time `at` |
| `news` | | | `last_lock`: the last `locked` event as on this pipe, with `at`, or null; `problems`: those nobody fetched. Fetched once, then forgotten |
| `bye` | | | the tray ends on purpose |
| `quit` | `mode` as in `lock` | | ends the host after locking |

- `create`, `change_password`, `show_recovery_key`, `reset_password` and `restore_files` need no unlocked vault. They are refused with `UNLOCKED` for a vault that is unlocked where they would write.
- A password is taken as it is typed, normalised to NFC as Cryptomator does. A new password has at least 8 characters.
- `lock_rules` holds until the host ends; the tray sends it again after each start. Until then the host uses its defaults: never when idle, on sleep, on workstation lock, not with the screen saver, never while files are open for writing, forget on sleep only.
- `remember` keeps the key of the vault, not the password, in the memory of the host after locking. It goes with `forget`, a changed or reset password, the end of the Windows session and the end of the host, also a forced one. `"remembered": true` without a key kept answers `NOT_REMEMBERED`.
- A new password by recovery key is refused with `WRONG_RECOVERY_KEY` unless the key belongs to this vault. A folder that is not there answers `STORAGE`.
- `health_start` with `fix` needs a locked vault (`UNLOCKED`) and holds it: it cannot be unlocked (`BUSY`) until `health_end`. A run ends with the connection that started it.
- The log has times, kinds, counts and error codes, no paths and no names; it is in local application data, at most 1 MiB and one older file.
- A wrong password answers `WRONG_PASSWORD`, a wrong recovery key `WRONG_RECOVERY_KEY`.

### Files to check after an unclean stop

`check_list` gives `{"item": "...", "kind": "open_for_writing" | "leftover", "name": "...", "path": "V:\\..." | null, "bytes": 0, "modified": "..."}`. `path` is null if the folder is not known any more; `name` too for a leftover whose name is lost.

`check_done` clears the entry with one of these actions:

- `keep`: an `open_for_writing` file stays as it is. A `leftover` is stored under its name with ` (recovered)`, or under `recovered <time>` if the name is lost, never over another file; the answer has its `path`.
- `delete`: only a `leftover`; deletes the temporary file.

Opening a file is the tray's business and clears nothing.

### Events only on the control pipe

| Event | Fields |
|---|---|
| `in_use_elsewhere` | `vault`, `file` (for `edit_anyway`), `path`, `program`; at most once a minute for the same file and program |
| `problem` | `vault`, `kind`, `path` or null: a conflict copy was made, a file could not be saved or deleted, contents failed to decrypt, a folder is broken. `kind` is one of `conflict_resolved` (both versions kept, one renamed), `conflict_resolution_failed`, `file_write_conflict` (another device changed a file that is open here with changes: the changes made here were refused, what the other device stored stays), `save_failed`, `delete_failed`, `decryption_failed`, `broken_dir_file`, `broken_file_node`, `hidden_entries_kept` (a folder was not deleted because it still holds stored entries that cannot be shown) |
| `health` | `run`, `check`, `progress` (0 to 1), `results`: new ones with `item`, `kind` (a fixed word for this sort of finding, the same for all of them and without a path, for "repair all of a kind"), `severity` (`good`, `info`, `warn`, `critical`), `text`, `can_fix`; `done` at the end |
| `ending` | `why`: the host ends on purpose or because something hangs |

`edit_anyway` lets programs on this device open the file for writing although another device says that it has it open. It holds for that file until the other device closes it or the vault is locked; the comparison before each save and the conflict copies go on protecting both versions.

## Errors

`HELLO_FIRST`, `PROTOCOL`, `BAD_REQUEST`, `UNKNOWN_COMMAND`, `NO_SUCH_VAULT`, `NO_SUCH_ITEM`, `BUSY` (with `holders`), `UNLOCKED`, `ANOTHER_VAULT_UNLOCKED`, `IN_USE_BY_ANOTHER_HOST`, `WRONG_PASSWORD`, `WRONG_RECOVERY_KEY`, `NOT_REMEMBERED`, `MAX_NAME_NEEDED`, `WEAK_PASSWORD`, `NOT_A_VAULT`, `NOT_SUPPORTED`, `FOLDER_NOT_EMPTY`, `DRIVE_IN_USE`, `NO_DRIVE_FREE`, `NO_WINFSP`, `STORAGE` (the vault folder does not answer or refuses), `INTERNAL`. `message` is English and for logs; a program that shows something to people words it by the code.

## The tray from another program

`VaultDrive.exe --unlock "<vault folder>"` (optionally `--drive V:`, `--read-only`, `--remember`, `--open`) opens the tray's unlock window for that folder, in the tray that runs already or in a new one. The password never passes through the caller.

`VaultDrive.exe --check "<vault folder>"` opens the window with the files to check and the leftovers of that vault; if it is locked, the unlock window first.

The program is found under `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\App Paths\VaultDrive.exe`, whose default value is its full path. The installer writes it, and the tray corrects it at its start if it is missing or leads to a program that is not there.

## Recognising the drive

The file system name of the volume is `VaultDrive`. This is a fixed value of this protocol; the label and the serial number are not.

## Size of a stored file

`docs/test-vectors/stored-size.json` has pairs of stored and real size for both ciphers, among them a file of only the header, sizes around the limits of a chunk, and stored sizes that cannot be (shorter than the header, or a rest too short to hold a byte). The tests of the core read the same file.
