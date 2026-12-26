"""Mounts a generated vault with vaultdrive-host, checks everything on the drive, and measures it.

    python -I mount-e2e.py --host vaultdrive-host.exe --testvault testvault.exe --work EMPTY_FOLDER
                           [--place NEW_FOLDER] [--drive X:] [--spare Y:] [--strict] [--measure-only]

`--place` puts the vault and the plain copy it is compared with somewhere else, for example on the
streaming drive. `testvault` is an example of vaultdrive-host. Checks: contents by hash, names in
any case and composition, aliases, refused changes, locking with an open file, a wrong password, and
storage that vanishes (a `subst` drive that is removed). Exit code 0 only if all of them passed; the
measured thresholds of the specification only count with `--strict`.
"""
import argparse, hashlib, json, os, pathlib, random, shutil, statistics, string, subprocess, sys
import threading, time

ap = argparse.ArgumentParser()
for name in ("host", "testvault", "work"):
    ap.add_argument("--" + name, required=True)
for name in ("place", "drive", "spare"):
    ap.add_argument("--" + name)
ap.add_argument("--strict", action="store_true")
ap.add_argument("--measure-only", action="store_true")
args = ap.parse_args()

PASSWORD = "only for this test"
MIB = 1 << 20
LARGE = 128 * MIB
work = pathlib.Path(args.work).resolve()
place = pathlib.Path(os.path.abspath(args.place)) if args.place else work / "place"
source, plain, vault = work / "source", place / "plain", place / "vault"
for path in (source, place):
    if path.exists():
        sys.exit(f"{path} exists already")
free = [c + ":" for c in reversed(string.ascii_uppercase) if not os.path.exists(c + ":\\")]
drive, spare = args.drive or free[0], args.spare or free[1]
for letter in (drive, spare):
    if letter not in free:
        sys.exit(f"{letter} is in use")
root = drive + "\\"
failed = []


def check(what, ok, detail=""):
    print("ok  " if ok else "FAIL", what, detail, flush=True)
    if not ok:
        failed.append(what)


class Host:
    """A running vaultdrive-host. Its output is read by threads, so that waiting has an end."""

    def __init__(self, vault, password=PASSWORD, read_only=False):
        self.started = time.perf_counter()
        cmd = [args.host, "mount", "--vault", str(vault), "--drive", drive]
        if read_only:
            cmd.append("--read-only")
        self.process = subprocess.Popen(
            cmd, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        self.lines, self.errors, self.news = [], [], threading.Condition()
        self.threads = [threading.Thread(target=self.follow, args=pair, daemon=True) for pair in (
            (self.process.stdout, self.lines), (self.process.stderr, self.errors))]
        for thread in self.threads:
            thread.start()
        self.tell(password)

    def follow(self, stream, lines):
        for line in stream:
            with self.news:
                lines.append(line.strip())
                self.news.notify_all()

    def tell(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def wait(self, line, seconds=30):
        with self.news:
            return self.news.wait_for(lambda: line in self.lines, seconds)

    def end(self, seconds=30):
        code = self.process.wait(seconds)
        for thread in self.threads:
            thread.join(5)
        return code

    def __enter__(self):
        if not self.wait("MOUNTED " + drive):
            self.process.kill()
            sys.exit(f"not mounted: {self.errors}")
        os.listdir(root)
        self.ready = time.perf_counter() - self.started
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def fill():
    rnd = random.Random(3)

    def put(path, data):
        path = source / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.utime(path, (1.5e9 + len(data), 1.5e9 + len(data)))

    for d in range(3):
        for i in range(500):
            put(f"many{d}/document {i:03}.txt", rnd.randbytes(rnd.randrange(3000)))
    for i in range(20):
        put(f"docs/scan {i:02}.pdf", rnd.randbytes(MIB))
    for i in range(3):
        put(f"photos/IMG_{i}.jpg", rnd.randbytes(5 * MIB + i))
    for size in (0, 1, 32767, 32768, 32769, 65536):
        put(f"sizes/{size}.bin", rnd.randbytes(size))
    put("Caf\u00e9/\u65e5\u672c\u8a9e/Gr\u00fc\u00dfe \U0001f680.txt", b"unicode")
    put("deep/" + "/".join(f"level {i}" for i in range(12)) + "/end.txt", b"deep")
    put("n" * 200 + ".txt", b"a long name")
    (source / "empty folder").mkdir()
    with open(source / "large.bin", "wb") as f:
        for _ in range(LARGE // MIB):
            f.write(rnd.randbytes(MIB))


def tree(top):
    found = {}
    for folder, dirs, files in os.walk(top, onerror=lambda e: check(f"list {e.filename}", False)):
        here = os.path.relpath(folder, top)
        for name in dirs:
            found[os.path.normpath(os.path.join(here, name))] = None
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            stat = os.stat(path)
            found[os.path.normpath(os.path.join(here, name))] = (stat.st_size, digest)
    return found


def refused(what, action):
    try:
        action()
    except OSError as e:
        check(f"refused: {what}", True, f"error {e.winerror or e.errno}")
    else:
        check(f"refused: {what}", False)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def check_contents():
    expected, shown = tree(source), tree(root)
    odd = {k: v for k, v in shown.items() if k.split("\\")[0] == "odd"}
    # what Cryptomator puts into every new vault
    rest = {k: v for k, v in shown.items() if k not in odd and k != "WELCOME.rtf"}
    differing = [k for k in expected.keys() | rest.keys() if expected.get(k) != rest.get(k)
                 or (k in expected) != (k in rest)]
    check("every folder and file is there with its contents", not differing,
          f"{len(expected)} entries {differing[:5]}")
    times = [k for k, v in expected.items() if v
             and abs(os.stat(source / k).st_mtime - os.stat(root + k).st_mtime) > 2]
    check("the time of every file", not times, times[:5])

    names = os.listdir(root + "odd")
    stored = sorted(read(f"{root}odd\\{name}").decode() for name in names)
    decomposed = "re\u0301sume\u0301.txt"
    check("every odd name opens its own file", stored == sorted(
        ["a:b.txt", "CON", "end.", "Twin.txt", "twin.txt", "plain.txt", decomposed]),
        ascii(names))
    check("another case", read(root + "ODD\\PLAIN.TXT") == b"plain.txt")
    check("decomposed name", read(f"{root}odd\\{decomposed}") == decomposed.encode())
    check("composed name", read(root + "odd\\r\u00e9sum\u00e9.txt") == decomposed.encode())
    check("not found", not os.path.exists(root + "nothing") and
          not os.path.exists(root + "nothing\\below"))
    listing = subprocess.run(["cmd", "/d", "/c", "dir", root + "many0\\*7.TXT"],
                             capture_output=True, text=True, errors="replace").stdout
    check("a pattern in capitals", listing.lower().count("7.txt") == 50)
    copy = work / "copy.jpg"
    subprocess.run(["cmd", "/d", "/c", "copy", root + "photos\\IMG_1.jpg", str(copy)],
                   capture_output=True, check=True)
    check("a copy is whole and can be changed",
          read(copy) == read(source / "photos/IMG_1.jpg") and os.access(copy, os.W_OK))

    refused("a new file", lambda: open(root + "new.txt", "wb"))
    refused("writing", lambda: open(root + "odd\\plain.txt", "r+b"))
    refused("a new folder", lambda: os.mkdir(root + "new"))
    refused("deleting", lambda: os.remove(root + "odd\\plain.txt"))
    refused("renaming", lambda: os.rename(root + "odd\\plain.txt", root + "odd\\x.txt"))
    refused("opening a folder as a file", lambda: open(root + "docs", "rb"))
    usage = shutil.disk_usage(root)
    check("size of the drive", usage.total > 0 and usage.free <= usage.total)


def timed(action, *argv):
    started = time.perf_counter()
    action(*argv)
    return time.perf_counter() - started


def scan(path):
    with os.scandir(path) as entries:
        if len([e.stat() for e in entries]) != 500:
            sys.exit(f"{path}: not 500 entries")


def stream(path):
    buffer = bytearray(MIB)
    with open(path, "rb", buffering=0) as f:
        total = 0
        while count := f.readinto(buffer):
            total += count
    if total != LARGE:
        sys.exit(f"{path}: {total} bytes")


def document(path):
    if len(read(path)) != MIB:
        sys.exit(f"{path}: not the whole document")


def rates(top):
    """Medians: a listing not asked for before, one asked for again, reading a document for the
    first time since the mount and again."""
    top = str(top).rstrip("\\") + "\\"
    first = [timed(scan, f"{top}many{d}") for d in range(3)]
    again = [timed(scan, f"{top}many{d}") for d in range(3)]
    # The virus scanner looks at a file when it is opened for the first time on a volume. It did so
    # with the plain ones when they were written, so only the second round compares like with like.
    new, seen = ([timed(document, f"{top}docs\\scan {i:02}.pdf") for i in range(20)] for _ in "12")
    return [statistics.median(x) for x in (first, again, new, seen)]


def measure():
    rates(plain)  # warm
    with Host(vault, read_only=True) as host:
        rates(root)  # the ciphertext is warm now
        host.tell("lock")
        check("locked after warming up", host.end() == 0)
    p = rates(plain)
    with Host(vault, read_only=True) as host:  # a new process with empty caches
        m = rates(root)
        mounted = host.ready
        # In turns, because uploads in the background slow down both.
        large = [[LARGE / MIB / timed(stream, f) for f in (plain / "large.bin", root + "large.bin")]
                 for _ in range(6)]
        for result, passes in zip((p, m), zip(*large[1:])):
            result.append(statistics.median(passes))
        print("     large file, MiB/s, plain and vault in turns:",
              [[round(x) for x in pair] for pair in large])
        host.tell("lock")
        check("locked after measuring", host.end() == 0)
    print(json.dumps({"plain": p, "mount": m, "seconds to a listed root": mounted}))
    rows = [
        ("first listing of 500 entries", p[0], m[0], m[0] <= 2 * p[0] and m[0] <= 0.150),
        ("repeated listing", p[1], m[1], m[1] <= 2 * p[1] and m[1] <= 0.150),
        ("a 1 MiB document, first time", p[2], m[2], m[2] <= 0.050),
        ("a 1 MiB document, seen before", p[3], m[3], m[3] <= 2 * p[3]),
    ]
    for what, a, b, ok in rows:
        report(f"{what}: plain {a * 1000:.1f} ms, vault {b * 1000:.1f} ms", ok)
    report(f"large file: plain {p[4]:.0f} MiB/s, vault {m[4]:.0f} MiB/s", m[4] >= p[4] / 2)
    report(f"from the start to a listed root: {mounted:.2f} s", mounted <= 5)
    measure_writes()


def write_workload(top):
    """Run the same write workload in a plain folder or on the mounted vault."""
    top = pathlib.Path(top)
    w = top / "stage4_work"
    w.mkdir()
    (w / "a.txt").write_bytes(b"hello")
    with open(w / "a.txt", "ab") as f:
        f.write(b" world")
    with open(w / "a.txt", "r+b") as f:
        f.truncate(5)
    (w / "over.txt").write_bytes(b"old contents")
    (w / "over.txt").write_bytes(b"new")
    # Atomic save as editors do it: write temp, close, replace target.
    tmp = w / "over.txt.tmp"
    tmp.write_bytes(b"atomic save v2")
    os.replace(tmp, w / "over.txt")
    # Long name + nested folder + delete.
    sub = w / "sub" / "nested"
    sub.mkdir(parents=True)
    long_name = "L" * 180 + ".txt"
    (sub / long_name).write_bytes(b"long name data")
    (w / "gone.txt").write_bytes(b"delete me")
    os.remove(w / "gone.txt")
    # Case-only rename.
    (w / "case.txt").write_bytes(b"case")
    os.rename(w / "case.txt", w / "Case.txt")


def check_writes():
    plain_cmp = place / "plain_rw"
    plain_cmp.mkdir()
    write_workload(plain_cmp)
    with Host(vault, read_only=False) as host:
        write_workload(root)
        check("write workload matches plain folder",
              tree(plain_cmp / "stage4_work") == tree(root + "stage4_work"))
        # Aliased entries in `odd/` refuse changes.
        odd_names = os.listdir(root + "odd")
        aliased = next(n for n in odd_names if " [" in n)
        refused("write to aliased entry", lambda: open(f"{root}odd\\{aliased}", "r+b"))
        refused("delete aliased entry", lambda: os.remove(f"{root}odd\\{aliased}"))
        refused("rename aliased entry",
                lambda: os.rename(f"{root}odd\\{aliased}", f"{root}odd\\renamed.txt"))
        host.tell("lock")
        check("locked after write checks", host.end() == 0)

    # Kill mid-write: large new file, overwritten file, middle edit.
    with Host(vault, read_only=False) as host:
        (pathlib.Path(root) / "kill_over.bin").write_bytes(b"O" * 100_000)
        (pathlib.Path(root) / "kill_mid.bin").write_bytes(b"M" * 100_000)
        f_new = open(root + "kill_new.bin", "wb", buffering=0)
        f_new.write(b"N" * 80_000)
        f_over = open(root + "kill_over.bin", "wb", buffering=0)
        f_over.write(b"X" * 40_000)
        f_mid = open(root + "kill_mid.bin", "r+b", buffering=0)
        f_mid.seek(32_768)
        f_mid.write(b"Z" * 16_384)
        host.process.kill()
        host.end()
        for f in (f_new, f_over, f_mid):
            try:
                f.close()
            except OSError:
                pass

    with Host(vault, read_only=False) as host:
        check("kill mid-write reported CHECK on next unlock",
              any(line.startswith("CHECK ") for line in host.lines), host.lines)
        check("partial new file has no real name after kill",
              not os.path.exists(root + "kill_new.bin"))
        check("untouched files intact after kill",
              read(root + "stage4_work\\over.txt") == b"atomic save v2")
        host.tell("lock")
        check("locked after kill recovery", host.end() == 0)


def measure_writes():
    def write_small(folder):
        d = pathlib.Path(folder) / "bench_small"
        d.mkdir(exist_ok=True)
        payload = b"x" * 4096
        for i in range(200):
            (d / f"f{i:03}.bin").write_bytes(payload)

    def write_large(folder):
        p = pathlib.Path(folder) / "bench_large.bin"
        block = b"y" * MIB
        with open(p, "wb", buffering=0) as f:
            for _ in range(64):
                f.write(block)

    plain_bench = place / "plain_bench"
    plain_bench.mkdir(exist_ok=True)
    p_small = timed(write_small, plain_bench)
    p_large = 64 / timed(write_large, plain_bench)
    with Host(vault, read_only=False) as host:
        v_small = timed(write_small, root)
        v_large = 64 / timed(write_large, root)
        host.tell("lock")
        check("locked after write benchmark", host.end() == 0)
    print(f"     write 200x4KiB: plain {p_small:.2f} s, vault {v_small:.2f} s")
    print(f"     write 64 MiB:   plain {p_large:.0f} MiB/s, vault {v_large:.0f} MiB/s")


def report(what, ok):
    if args.strict:
        check(what, ok)
    else:
        print("ok  " if ok else "SLOW", what, flush=True)


def check_locks():
    with Host(vault, read_only=True) as host:
        check_contents()
        file = open(root + "large.bin", "rb", buffering=0)
        file.read(MIB)
        host.tell("lock")
        said = host.wait("LOCKED", 15)
        check("the drive is gone when the lock is announced", said and not os.path.exists(root))
        check("locked with an open file", said and host.end() == 0)
        refused("reading after the lock", lambda: file.read(MIB))
        try:
            file.close()
        except OSError:
            pass
        check("the drive is gone", not os.path.exists(root))
        # Kinds only: names from the vault must not get into anybody's log.
        check("nothing but kinds of events was said", all(
            e.startswith("event: ") and " " not in e[7:] for e in host.errors), host.errors)
    with Host(vault, read_only=True) as host:
        host.process.stdin.close()
        check("locked when the input ends", host.end() == 0 and not os.path.exists(root))
    host = Host(vault, "wrong", read_only=True)
    check("wrong password", host.end() == 3, host.errors)

    subprocess.run(["subst", spare, str(place)], check=True)
    try:
        with Host(spare + "\\vault", read_only=True) as host:
            file = open(root + "large.bin", "rb", buffering=0)
            file.read(MIB)
            subprocess.run(["subst", spare, "/d"], check=True)
            started = time.monotonic()
            try:
                os.listdir(root + "many1")
            except OSError:
                pass
            check("vanished storage locks the vault", host.wait("LOCKED storage-lost", 30)
                  and host.end() == 6, f"after {time.monotonic() - started:.1f} s")
            refused("reading after the loss", lambda: file.read(MIB))
            check("the drive is gone again", not os.path.exists(root))
    finally:
        if os.path.exists(spare + "\\"):
            subprocess.run(["subst", spare, "/d"])


fill()
place.mkdir(parents=True)
shutil.copytree(source, plain)
subprocess.run([args.testvault, str(vault), PASSWORD, str(source)], check=True)
if not args.measure_only:
    check_locks()
    check_writes()
measure()
print("FAILED: " + ", ".join(failed) if failed else "PASSED")
sys.exit(bool(failed))
