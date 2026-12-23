# vaultdrive-migrate

Copies a folder into any mounted vault drive (VaultDrive, Cryptomator) and proves that everything
arrived. The source is only ever read.

    vaultdrive-migrate --state D:\migration scan --source S:\ --all-synced --expect-files 12345 --expect-size 512.3GB
    vaultdrive-migrate --state D:\migration copy --target V:\ --approve PLAN --cache-dir D:\DriveCache
    vaultdrive-migrate --state D:\migration verify --target V:\ --label cryptomator --remounted

1. `scan` writes `report.txt`, `entries.tsv` (every entry with what happens to it) and
   `decisions.txt`. Folders it is not sure about are questions there; answer them and scan again. A
   plan with open points cannot be copied: undecided folders, totals that differ from the old
   provider's, files that are only online, folders the old client does not sync (`--not-synced`),
   two names that are one on the target.
2. `copy` carries out the plan whose number is given. It can be stopped or killed at any time; the
   same command goes on. It waits while the upload is behind or the cache disk of Drive for Desktop
   gets full. It never replaces anything it did not write itself; `--rewrite PATH` sets such a file
   aside under another name. A file `.vaultdrive-migrate-…` marks the target; delete it at the end.
   What was copied earlier is recognised by size and time. Before you give up the source, run it once
   with `--recheck-source`: that reads the whole source again and compares the contents.
   Windows cannot store times before 1980 on a WebDAV drive; such files are dated 1980 there, and
   `copy` says how many. Their contents are the same.
3. Lock and unlock the vault, then `verify` reads every file back, also inside the zips. It passes
   only if `copy` had carried out the same plan completely. Repeat it
   with another program or on another computer (copy the state folder there); `--sample N` checks N
   files and lists their hashes.

A folder with a project marker (`.git`, `Cargo.toml`, `package.json`, `*.sln`, Gradle, ...) becomes
one zip; the outermost marker counts. Build folders (`target`, `node_modules`, `bin`, `obj`, `build`,
`.gradle`) are left out if their marker lies next to them and git tracks nothing in them. Links are
listed and not followed. A state folder belongs to one source and one target.

Exit codes: 0 done, 1 something is left to do, 2 the command could not be carried out. The state
folder holds file names and hashes in clear: keep it on a local disk and delete it at the end.
