"""Takes vaultdrive-migrate through a whole migration into a real Cryptomator drive.

    python -I migrate-e2e.py --helper vaultdrive-migrate.exe --classpath-file cp.txt --java java.exe
                             --work EMPTY_FOLDER [--vault NEW_FOLDER] [--cache-dir FOLDER] [--drive X:]

`cp.txt` comes from `mvn -f tools/fixture-gen/pom.xml compile dependency:build-classpath
-Dmdep.outputFile=cp.txt`.

The vault is mounted by Cryptomator's cryptofs and its WebDAV server (tools/fixture-gen, `mount`).
Steps: scan, copy (killed twice on the way), unmount, mount, verify, unmount, health check; then a
damaged ciphertext file must make the verification fail. Exit code 0 only if all of it happened.
"""
import argparse, os, pathlib, random, shutil, string, subprocess, sys, time

ap = argparse.ArgumentParser()
for name in ("helper", "classpath-file", "java", "work"):
    ap.add_argument("--" + name, required=True)
ap.add_argument("--vault", help="put the vault here, for example on the streaming drive")
ap.add_argument("--cache-dir", help="pace the copy by Drive for Desktop, whose cache is here")
ap.add_argument("--drive", help="the drive letter to use, for example X:")
args = ap.parse_args()
work = pathlib.Path(args.work).resolve()
vault = pathlib.Path(args.vault).resolve() if args.vault else work / "vault"
source, state = work / "source", work / "state"
for path in (vault, source, state):
    if path.exists():
        sys.exit(f"{path} exists already")
classes = pathlib.Path(__file__).resolve().parent / "fixture-gen/target/classes"
classpath = f"{classes};{pathlib.Path(args.classpath_file).read_text().strip()}"
drive = args.drive or next(
    c for c in reversed(string.ascii_uppercase) if not os.path.exists(c + ":\\")) + ":"
drive += "\\"
if os.path.exists(drive):
    sys.exit(f"{drive} is in use")


def java(*argv, **kw):
    return subprocess.Popen(
        [args.java, "--enable-native-access=ALL-UNNAMED", "-cp", classpath,
         "org.cryptomator.cli.fixtures.Gen", *map(str, argv)], text=True, **kw)


class Mounted:
    def __enter__(self):
        self.process = java("mount", vault, drive, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        for line in self.process.stdout:
            if line.strip() == "MOUNTED":
                break
        else:
            sys.exit("the vault was not mounted")
        end = time.monotonic() + 20
        while not os.path.exists(drive):
            if time.monotonic() > end:
                sys.exit("the drive did not appear")
            time.sleep(0.1)

    def __exit__(self, *_):
        out, _ = self.process.communicate(timeout=60)
        if self.process.returncode or "UNMOUNTED" not in out:
            sys.exit("the vault was not unmounted cleanly")


def helper(*argv):
    return [args.helper, "--state", str(state), *map(str, argv)]


def run(expected, *argv):
    print(">", *argv[:1], flush=True)
    started = time.monotonic()
    result = subprocess.run(helper(*argv), text=True, encoding="utf-8", stdout=subprocess.PIPE)
    print(result.stdout[-1500:], f"[{time.monotonic() - started:.1f} s]", flush=True)
    if result.returncode != expected:
        sys.exit(f"exit code {result.returncode} instead of {expected}")
    return result.stdout


def fill():
    rnd = random.Random(7)

    def put(path, data):
        file = source / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        when = 1_000_000_000 + rnd.randrange(700_000_000) + rnd.random()
        os.utime(file, (when, when))

    for i in range(150):
        put(f"documents/{i % 10}/paper {i}.txt", rnd.randbytes(rnd.randrange(60_000)))
    put("documents/empty.txt", b"")
    os.utime(source / "documents/empty.txt", (0, 0))  # some drives list empty files as from 1970
    put("documents/undated.txt", b"from 1975")
    os.utime(source / "documents/undated.txt", (157766400, 157766400))
    put("documents/exactly one chunk.bin", rnd.randbytes(32768))
    put("documents/Übergrößenträger " + "n" * 200 + ".txt", b"long name")
    put("documents/日本語 😀.txt", b"names")
    (source / "documents/nothing").mkdir()
    for i in range(3):
        put(f"media/film {i}.bin", rnd.randbytes(20_000_000 + i))
    for i in range(200):
        put(f"code/app/src/{i % 7}/f{i}.rs", b"fn f() {}\n" * rnd.randrange(2000))
    put("code/app/Cargo.toml", b"[package]\n")
    put("code/app/target/debug/app.exe", rnd.randbytes(500_000))
    for command in (["init", "-q"], ["add", "Cargo.toml", "src"]):
        subprocess.run(["git", "-C", str(source / "code/app"), "-c", "core.autocrlf=false", *command],
                       check=True, stderr=subprocess.DEVNULL)


work.mkdir(parents=True, exist_ok=True)
fill()
report = run(0, "scan", "--source", source, "--all-synced", "--no-totals", "test data")
plan = report.split()[2]
copy = ["copy", "--target", drive, "--approve", plan]
copy += ["--cache-dir", args.cache_dir] if args.cache_dir else ["--no-pacing"]
with Mounted():
    kills = 0
    for files in (40, 120):
        process = subprocess.Popen(helper(*copy), stdout=subprocess.DEVNULL)
        journal = state / "journal.jsonl"
        while process.poll() is None:
            if journal.exists() and journal.read_bytes().count(b'"published"') >= files:
                process.kill()
                process.wait()
                kills += 1
        print("killed" if process.returncode else "finished", flush=True)
    if "  2 files from before 1980" not in run(0, *copy):
        sys.exit("the files that Windows cannot date over WebDAV were not reported")
    before = journal.read_bytes()
    run(0, *copy, "--recheck-source")
    if journal.read_bytes() != before:
        sys.exit("a complete copy was written again")
    if kills != 2:
        sys.exit("the copy was not interrupted")
    if list(pathlib.Path(drive).rglob("*.part")):
        sys.exit("an unfinished file is left")
with Mounted():
    run(0, "verify", "--target", drive, "--label", "cryptomator", "--remounted")
    run(0, "verify", "--target", drive, "--label", "sample", "--remounted", "--sample", 20)
print("> health", flush=True)
if java("health", vault).wait():
    sys.exit("the vault is not healthy")

largest = max((p for p in (vault / "d").rglob("*.c9r") if p.is_file()), key=lambda p: p.stat().st_size)
with open(largest, "r+b") as f:
    f.seek(largest.stat().st_size // 2)
    byte = f.read(1)
    f.seek(-1, 1)
    f.write(bytes([byte[0] ^ 1]))
with Mounted():
    if "FAILED" not in run(1, "verify", "--target", drive, "--label", "damaged", "--remounted"):
        sys.exit("the damage was not found")
if args.vault:
    shutil.rmtree(vault)
print("E2E PASSED")
