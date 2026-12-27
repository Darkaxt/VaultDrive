"""Mounts a generated vault with vaultdrive-host, checks everything on the drive, and measures it.

    python -I mount-e2e.py --host vaultdrive-host.exe --testvault testvault.exe --work EMPTY_FOLDER
                           [--place NEW_FOLDER] [--drive X:] [--spare Y:] [--strict]
                           [--only locks,writes,live,devices,measure]

`--place` puts the vault and the plain copy it is compared with somewhere else, for example on the
streaming drive. `testvault` is an example of vaultdrive-host. Checks: contents by hash, names in
any case and composition, aliases, refused changes, locking with an open file, a wrong password,
storage that vanishes (a `subst` drive that is removed), changes of the ciphertext by others, and
two devices with the same vault. Exit code 0 only if all of them passed; the
measured thresholds of the specification only count with `--strict`. Parts named with `--only` can
run at the same time with folders and letters of their own; `measure` has to run alone.
"""
import argparse, ctypes, hashlib, json, os, pathlib, random, shutil, statistics, string, subprocess, sys
import threading, time

ap = argparse.ArgumentParser()
for name in ("host", "testvault", "work"):
    ap.add_argument("--" + name, required=True)
for name in ("place", "drive", "spare", "keep-vault"):
    ap.add_argument("--" + name)
ap.add_argument("--strict", action="store_true")
ap.add_argument("--only", default="locks,writes,live,devices,measure")
args = ap.parse_args()

PASSWORD = "test-password-123"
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

    def __init__(self, vault, password=PASSWORD, read_only=False, letter=drive, profile=None):
        self.started, self.letter = time.perf_counter(), letter
        cmd = [args.host, "mount", "--vault", str(vault), "--drive", letter]
        # Another profile makes it another device: a vault is mounted for writing once on each.
        env = {**os.environ, "LOCALAPPDATA": str(profile)} if profile else None
        if read_only:
            cmd.append("--read-only")
        self.process = subprocess.Popen(
            cmd, env=env, stdin=subprocess.PIPE,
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
        if not self.wait("MOUNTED " + self.letter):
            self.process.kill()
            sys.exit(f"not mounted: {self.errors}")
        os.listdir(self.letter + "\\")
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


def refused(what, action, error=None):
    """`error` if it has to be this one of the system."""
    try:
        action()
    except OSError as e:
        check(f"refused: {what}", error in (None, e.winerror), f"error {e.winerror or e.errno}")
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
        ["a:b.txt", "CON", "end.", "Twin.txt", "twin.txt", "plain.txt", decomposed,
         "twin.txt"]),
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
        link = f"{root}odd\\link to twin.txt"
        refused("write to an aliased entry through a link", lambda: open(link, "r+b"))
        check("read an aliased entry through a link", read(link) == b"twin.txt")
        # Delete and recreate the same name 50 times (also with a second handle closed just before).
        recreate_path = root + "stage4_work\\recreate.bin"
        recreate_ok = True
        for i in range(50):
            payload = f"round-{i:02}".encode()
            with open(recreate_path, "wb") as f:
                f.write(payload)
            second = open(recreate_path, "rb")
            second.read(4)
            second.close()
            os.remove(recreate_path)
            with open(recreate_path, "wb") as f:
                f.write(payload + b"!")
            if read(recreate_path) != payload + b"!":
                recreate_ok = False
                break
            os.remove(recreate_path)
        check("delete and recreate same name 50 times", recreate_ok)
        host.tell("lock")
        check("locked after write checks", host.end() == 0)

    if args.keep_vault:
        save_interop_vault(pathlib.Path(args.keep_vault))

    # Kill mid-write: large new file, overwritten file, middle edit (full 32 KiB block).
    with Host(vault, read_only=False) as host:
        (pathlib.Path(root) / "kill_over.bin").write_bytes(b"O" * 100_000)
        (pathlib.Path(root) / "kill_mid.bin").write_bytes(b"M" * (3 * 32_768))
        f_new = open(root + "kill_new.bin", "wb", buffering=0)
        f_new.write(b"N" * 80_000)
        f_over = open(root + "kill_over.bin", "wb", buffering=0)
        f_over.write(b"X" * 40_000)
        f_mid = open(root + "kill_mid.bin", "r+b", buffering=0)
        f_mid.seek(32_768)
        f_mid.write(b"Z" * 32_768)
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
        # Both modified files open; every 32 KiB block of kill_mid.bin is wholly old or wholly new.
        over_data = read(root + "kill_over.bin")
        mid_data = read(root + "kill_mid.bin")
        blocks_ok = (len(mid_data) == 3 * 32_768 and all(
            mid_data[off:off + 32_768] in (b"M" * 32_768, b"Z" * 32_768)
            for off in range(0, len(mid_data), 32_768)
        ))
        check("kill_over.bin and kill_mid.bin readable with whole blocks",
              over_data == b"X" * len(over_data) and blocks_ok)
        # Wait briefly for background leftover scan to finish and report LEFTOVER_TEMP_FILE.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and "event: LEFTOVER_TEMP_FILE" not in host.errors:
            time.sleep(0.1)
        has_vdtmp = any(vault.rglob("*.vdtmp"))
        check("leftover .vdtmp kept and reported",
              has_vdtmp and "event: LEFTOVER_TEMP_FILE" in host.errors, host.errors)
        host.tell("lock")
        check("locked after kill recovery", host.end() == 0)


class Listener:
    """What a program is told that watches a folder of the drive, as Explorer does."""

    def __init__(self, folder):
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.CreateFileW.restype = ctypes.c_void_p
        self.handle = self.kernel.CreateFileW(folder, 1, 7, None, 3, 0x02000000, None)
        self.told, self.news = [], threading.Condition()
        threading.Thread(target=self.listen, daemon=True).start()
        time.sleep(0.5)  # until the first request is on its way

    def listen(self):
        buffer, length = ctypes.create_string_buffer(65536), ctypes.c_uint32()
        while self.kernel.ReadDirectoryChangesW(ctypes.c_void_p(self.handle), buffer, 65536, True,
                                                0x1B, ctypes.byref(length), None, None):
            at = 0
            while length.value:
                step, action, size = (int.from_bytes(buffer.raw[at + i:at + i + 4], "little")
                                      for i in (0, 4, 8))
                name = buffer.raw[at + 12:at + 12 + size].decode("utf-16-le", "replace")
                with self.news:
                    self.told.append((action, name))
                    self.news.notify_all()
                if not step:
                    break
                at += step

    def hears(self, action, name, seconds=15):
        with self.news:
            return self.news.wait_for(lambda: (action, name) in self.told, seconds)


ADDED, REMOVED, MODIFIED = 1, 2, 3


def nodes():
    return {p for p in (vault / "d").glob("*/*/*") if p.suffix in (".c9r", ".c9s")
            and p.name != "dirid.c9r"}


def check_live():
    """Somebody else changes the ciphertext while the drive is there."""
    with Host(vault) as host:
        folder = root + "live"
        os.mkdir(folder)

        def new_node(name, data):
            before = nodes()
            (pathlib.Path(folder) / name).write_bytes(data)
            time.sleep(0.5)
            [node] = nodes() - before
            return node

        first, long_name = new_node("first.txt", b"first"), "l" * 200 + ".txt"
        long_node = new_node(long_name, b"long")
        os.listdir(folder)
        listener, aside = Listener(folder), place / "aside"
        # As fast as it happens here; no listing was asked for meanwhile.
        started = time.perf_counter()
        os.rename(first, aside)
        check("a file somebody deletes: programs are told", listener.hears(REMOVED, "first.txt"),
              f"after {time.perf_counter() - started:.1f} s")
        check("it is gone", os.listdir(folder) == [long_name]
              and not os.path.exists(folder + "\\first.txt"))
        started = time.perf_counter()
        os.rename(aside, first)
        check("a file somebody adds: programs are told", listener.hears(ADDED, "first.txt"),
              f"after {time.perf_counter() - started:.1f} s")
        check("it is there", read(folder + "\\first.txt") == b"first")

        shutil.copy2(first, first.with_name(first.stem + " (1).c9r"))
        shutil.copytree(long_node, long_node.with_name(long_node.stem + " (1).c9s"))
        told = [listener.hears(ADDED, name.replace(".txt", " (1).txt"))
                for name in ("first.txt", long_name)]
        check("copies of the sync client get names of their own", all(told) and sorted(
            os.listdir(folder)) == ["first (1).txt", "first.txt",
                                    long_name.replace(".txt", " (1).txt"), long_name])

        # Another file takes the place of an open one.
        target = new_node("open.bin", b"A" * (20 * MIB))
        other = new_node("other.bin", b"B" * (20 * MIB))
        reader = open(folder + "\\open.bin", "rb", buffering=0)
        begin = reader.read(4096)
        # As a local program does it: Windows replaces no open file with a single rename.
        os.rename(target, place / "replaced")
        os.rename(other, target)
        time.sleep(0.05)  # for 20 ms a read may rely on the last check
        seen, refused = b"", False
        try:
            while part := reader.read(MIB):
                seen += part
        except OSError:
            refused = True
        check("reading a replaced file fails, and nothing of the new one is seen",
              refused and begin == b"A" * 4096 and set(seen) <= set(b"A"), f"{len(seen)} bytes more")
        reader.close()
        check("opened again it is the new one", read(folder + "\\open.bin") == b"B" * (20 * MIB))

        # A folder arrives: node, id, and at last its contents.
        contents = set((vault / "d").glob("*/*"))
        os.mkdir(folder + "\\trip")
        (pathlib.Path(folder) / "trip" / "ticket.txt").write_bytes(b"ticket")
        [content] = set((vault / "d").glob("*/*")) - contents
        os.rename(content, aside)
        check("a folder without its contents is hidden", listener.hears(REMOVED, "trip")
              and "trip" not in os.listdir(folder))
        listener.told.clear()
        os.rename(aside, content)
        check("and appears when they arrive", listener.hears(ADDED, "trip")
              and os.listdir(folder + "\\trip") == ["ticket.txt"])

        # More at once than the system reports one by one.
        crowd = [first.with_name("Z" * 24 + f"{i:04}.c9r") for i in range(3000)]
        for path in crowd:
            path.write_bytes(b"")
        listener.told.clear()
        os.rename(first, aside)
        check("a change in a crowd is not lost", listener.hears(REMOVED, "first.txt", 30))
        for path in crowd:
            path.unlink()
        os.rename(aside, first)
        host.tell("lock")
        check("locked while somebody watches", host.end() == 0)


def check_devices():
    """Two devices have the vault open and tell each other what they do."""
    profile, there = work / "other device", spare + "\\"

    def until(condition, seconds=30):
        started = time.perf_counter()
        while not condition():
            if time.perf_counter() - started > seconds:
                return None
            time.sleep(0.1)
        return time.perf_counter() - started

    in_use = 32  # by another process
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p

    def error_of_writing(path):
        """The error of the system for opening it to read and write, 0 if there is none. That of `open`
        is one of the C library, which has the same one for everything that is refused."""
        handle = kernel.CreateFileW(path, 0xC0000000, 7, None, 3, 0, None)
        if handle == ctypes.c_void_p(-1).value:
            return ctypes.get_last_error()
        kernel.CloseHandle(ctypes.c_void_p(handle))
        return 0

    def is_locked(path):
        return error_of_writing(path) == in_use

    def is_free(path):
        return error_of_writing(path) == 0

    with Host(vault) as host:
        with Host(vault, letter=spare, profile=profile) as other:
            os.mkdir(root + "both")
            until(lambda: os.path.exists(there + "both"))
            mine, theirs = root + "both\\letter.txt", there + "both\\letter.txt"
            pathlib.Path(mine).write_bytes(b"one")
            check("the other device sees a new file",
                  until(lambda: os.path.exists(theirs) and read(theirs) == b"one") is not None)
            listener, before = Listener(root + "both"), os.stat(mine)
            with open(theirs, "r+b") as file:
                file.write(b"two")
            os.utime(theirs, ns=(before.st_atime_ns, before.st_mtime_ns))
            started = time.perf_counter()
            check("a change that shows in neither size nor time is told",
                  listener.hears(MODIFIED, "letter.txt"),
                  f"after {time.perf_counter() - started:.1f} s")
            check("and read", read(mine) == b"two" and os.stat(mine).st_size == 3)

            file = open(theirs, "r+b")
            took = until(lambda: is_locked(mine))
            check("a file open for writing on one device is in use on the other",
                  took is not None, f"after {took or 0:.1f} s")
            check("it can still be read", read(mine) == b"two")
            refused("deleting it", lambda: os.remove(mine), in_use)
            refused("replacing it", lambda: (pathlib.Path(root + "both\\new.txt").write_bytes(b"x"),
                                             os.replace(root + "both\\new.txt", mine)), in_use)
            file.close()
            took = until(lambda: is_free(mine))
            check("and free when it is closed there", took is not None, f"after {took or 0:.1f} s")

            file = open(theirs, "r+b")
            until(lambda: is_locked(mine))
            other.process.kill()  # like a crash: nobody says goodbye
            other.process.wait()
            check("after a crash it is in use for the moment", is_locked(mine))
            try:
                file.close()
            except OSError:
                pass
        with Host(vault, letter=spare, profile=profile) as other:
            took = until(lambda: is_free(mine))
            check("and free when the vault is opened there again", took is not None,
                  f"after {took or 0:.1f} s")
            other.tell("lock")
            check("the other device locks", other.end() == 0)
        host.tell("lock")
        check("and this one", host.end() == 0)
    check("each device left one beacon for each time",
          len(list((vault / "beacons").glob("*.lock"))) >= 2)


def save_interop_vault(keep_dir):
    """Creates a clean vault, runs write_workload through the drive, and saves it + expected.json
    in the layout that `Gen accept` in tools/fixture-gen reads."""
    empty_src = work / "interop_empty"
    empty_src.mkdir(exist_ok=True)
    clean_vault = place / "interop_vault"
    subprocess.run(
        [args.testvault, "--clean", str(clean_vault), PASSWORD, str(empty_src)],
        check=True,
    )
    with Host(clean_vault, read_only=False) as host:
        write_workload(root)
        expected = expected_json_entries(root)
        host.tell("lock")
        check("locked interop vault", host.end() == 0)
    out = keep_dir / "drive"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    shutil.copytree(clean_vault, out / "vault")
    (out / "expected.json").write_text(json.dumps(expected, indent=2), encoding="utf-8")


def expected_json_entries(top):
    entries = []
    for folder, dirs, files in os.walk(top):
        rel_dir = os.path.relpath(folder, top)
        for name in dirs:
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            entries.append({"path": "/" + rel.replace("\\", "/"), "type": "dir"})
        for name in files:
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            full = os.path.join(folder, name)
            with open(full, "rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            entries.append({
                "path": "/" + rel.replace("\\", "/"),
                "type": "file",
                "size": os.path.getsize(full),
                "sha256": digest,
            })
    entries.sort(key=lambda e: e["path"])
    return entries


def measure_writes():
    def write_small(folder):
        d = pathlib.Path(folder) / "bench_small"
        d.mkdir(exist_ok=True)
        payload = b"x" * 4096
        times = []
        for i in range(500):
            t0 = time.perf_counter()
            (d / f"f{i:03}.bin").write_bytes(payload)
            times.append(time.perf_counter() - t0)
        return sum(times), sum(times[:100]) / 100 * 1000, sum(times[-100:]) / 100 * 1000

    def write_1000_open(folder):
        p = pathlib.Path(folder) / "bench_1000_writes.bin"
        block = b"w" * 4096
        t0 = time.perf_counter()
        with open(p, "wb", buffering=0) as f:
            for _ in range(1000):
                f.write(block)
        return time.perf_counter() - t0

    def write_large(folder):
        p = pathlib.Path(folder) / "bench_large.bin"
        block = b"y" * MIB
        with open(p, "wb", buffering=0) as f:
            for _ in range(64):
                f.write(block)

    plain_bench = place / "plain_bench"
    plain_bench.mkdir(exist_ok=True)
    p_tot, p_first, p_last = write_small(plain_bench)
    p_1k = write_1000_open(plain_bench)
    p_large = 64 / timed(write_large, plain_bench)
    with Host(vault, read_only=False) as host:
        v_tot, v_first, v_last = write_small(root)
        v_1k = write_1000_open(root)
        v_large = 64 / timed(write_large, root)
        host.tell("lock")
        check("locked after write benchmark", host.end() == 0)
    print(f"     write 500x4KiB: plain {p_tot:.2f} s ({p_first:.2f}/{p_last:.2f} ms first/last 100), "
          f"vault {v_tot:.2f} s ({v_first:.2f}/{v_last:.2f} ms first/last 100)")
    print(f"     1000x4KiB open writes: plain {p_1k * 1000:.1f} ms, vault {v_1k * 1000:.1f} ms")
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
        # Kinds (and optional numeric count) only: names from the vault must not get into a log.
        def is_safe_event(line):
            parts = line.split()
            return (len(parts) == 2 and parts[0] == "event:") or (
                len(parts) == 3 and parts[0] == "event:" and parts[2].isdigit()
            )
        check("nothing but kinds of events was said",
              all(is_safe_event(e) for e in host.errors), host.errors)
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
parts = {"locks": check_locks, "writes": check_writes, "live": check_live,
         "devices": check_devices, "measure": measure}
for part in args.only.split(","):
    parts[part]()
print("FAILED: " + ", ".join(failed) if failed else "PASSED")
sys.exit(bool(failed))
