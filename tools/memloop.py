"""Timeline scanner: poll processes and report new PE headers, private executable
regions and byte-pattern hits while a launch is in progress.

usage: memloop.py <duration_s> <interval_ms> <out.txt> <patterns> <proc>[,proc...]

patterns: comma separated ASCII strings, 'hex:' prefix for raw bytes, '-' for none.
Read-only: OpenProcess(QUERY_INFORMATION|VM_READ), VirtualQueryEx, ReadProcessMemory.

Process start/exit times come from a separate 100 ms watcher thread, so they do not
depend on how long a scanning pass takes. Each pass is cut after MAX_PASS seconds.
MEM_IMAGE regions (system DLLs, host images) are skipped.
Small processes (<= 512 MiB scannable, e.g. the loader) are rescanned every tick.
Large processes (the game): executable regions only, scanned when they first appear.
Pattern hits inside executable regions are always reported; hits elsewhere are
remembered silently during the first complete pass and only reported when new.
For every allocation that gets an executable region of >= 1 MiB, the first page is
captured (zeroed? any MZ/PE signature?) and the layout of its regions is reported
whenever it changes.
"""
import ctypes
import hashlib
import struct
import sys
import threading
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

TH32CS_SNAPPROCESS = 0x2
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
PAGE_GUARD = 0x100
EXEC = {0x10, 0x20, 0x40, 0x80}
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
PROT_NAME = {0x02: "R", 0x04: "RW", 0x08: "WC", 0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "RXWC"}
TYPE_NAME = {0x20000: "PRIVATE", 0x40000: "MAPPED"}
CHUNK = 16 << 20
OVERLAP = 0x400
SMALL_LIMIT = 512 << 20
MAX_REGION = 256 << 20
EXEC_BUDGET = 192 << 20
MAX_PASS = 3.0
MAX_EXEC_HITS = 300
MAX_DATA_HITS = 100
MAX_EXEC_LINES = 300
MIN_TRACK = 1 << 20
MAX_TRACK = 64
RECHECK = 1.5
MAX_PROBES = 40
PROBE_EVERY = 10.0

T0 = time.time()


def now():
    return time.time() - T0


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]


k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32FirstW.restype = wintypes.BOOL
k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.restype = wintypes.BOOL
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                               ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


def processes():
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    out = []
    ok = k32.Process32FirstW(snap, ctypes.byref(entry))
    while ok:
        out.append((entry.th32ProcessID, entry.szExeFile))
        ok = k32.Process32NextW(snap, ctypes.byref(entry))
    k32.CloseHandle(snap)
    return out


def read(h, addr, size):
    """Read [addr, addr+size); on a partial failure retry in halves down to 64 KiB."""
    if size <= 0:
        return b""
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, addr, buf, size, ctypes.byref(got)) and got.value == size:
        return buf.raw
    if size <= 0x10000:
        return buf.raw[:got.value]
    half = size // 2
    return read(h, addr, half) + read(h, addr + half, size - half)


def pe_info(blob, off):
    """Describe the PE whose signature is at blob[off]; None when it is not a PE."""
    if off + 0x40 > len(blob):
        return None
    machine, nsec, ts = struct.unpack_from("<HHI", blob, off + 4)
    if machine not in (0x8664, 0x14C, 0xAA64) or not 0 < nsec <= 96:
        return None
    optsz, = struct.unpack_from("<H", blob, off + 20)
    if optsz not in (0x10B, 0x20B):
        return None
    chars, = struct.unpack_from("<H", blob, off + 22)
    entry, = struct.unpack_from("<I", blob, off + 24 + 16)
    image, = struct.unpack_from("<I", blob, off + 24 + 56)
    names = []
    for i in range(nsec):
        s = off + 24 + optsz + i * 40
        if s + 40 > len(blob):
            break
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", blob, s + 8)
        names.append("%s rva=0x%x vsize=0x%x raw=0x%x@0x%x" % (
            blob[s:s + 8].rstrip(b"\0").decode("latin1") or "-", vaddr, vsize, rsize, rptr))
    return "machine=0x%x nsec=%d ts=0x%x image=0x%x entry=0x%x chars=0x%x | %s" % (
        machine, nsec, ts, image, entry, chars, "; ".join(names))


def find_mz(blob, off):
    """Offset of a DOS header whose e_lfanew points to the PE signature at off."""
    lo = max(0, off - 0x400)
    p = blob.rfind(b"MZ", lo, off)
    while p != -1:
        if p + 0x40 <= len(blob) and struct.unpack_from("<I", blob, p + 0x3C)[0] == off - p:
            return p
        p = blob.rfind(b"MZ", lo, p)
    return None


def printable(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def hexdump(b):
    lines = []
    for i in range(0, len(b), 32):
        lines.append("     %04x  %s  %s" % (i, b[i:i + 32].hex(), printable(b[i:i + 32])))
    return "\n" + "\n".join(lines)


class State:
    def __init__(self, name):
        self.name = name
        self.exec = set()       # executable regions already reported
        self.scanned = set()    # regions already scanned in budgeted mode
        self.pes = set()        # PE signature addresses already reported
        self.seen = {}          # pattern -> addresses ever seen
        self.nhits = [0, 0]     # reported hits: [executable, other]
        self.exec_lines = 0
        self.baseline = False   # first complete whole-process pass finished
        self.total = None       # scannable bytes on the previous pass
        self.allocs = {}        # allocation base -> (page digest, next recheck time)
        self.layout = {}        # allocation base -> last reported layout signature
        self.probes = []        # (address, pattern, sample) of hits in executable regions
        self.next_probe = 0.0   # when to re-read the probes next


def first_page(log, pid, name, h, alloc, st):
    """Describe the first page of an allocation once and whenever it changes."""
    page = read(h, alloc, 0x1000)
    if len(page) != 0x1000:
        digest = "unreadable"
        prev = st.allocs.get(alloc, (None, 0))[0]
        st.allocs[alloc] = (digest, now() + RECHECK)
        if prev != digest:
            log("pid=%d %s allocation 0x%x first page: not readable (got %d bytes)" % (pid, name, alloc, len(page)), True)
        return
    digest = hashlib.sha1(page).hexdigest()[:12]
    if st.allocs.get(alloc, (None, 0))[0] == digest:
        return
    st.allocs[alloc] = (digest, now() + RECHECK)
    nz = sum(1 for b in page[:0x400] if b)
    log("pid=%d %s allocation 0x%x first page: nonzero_bytes_in_1K=%d MZ@%d PE@%d sha1=%s" % (
        pid, name, alloc, nz, page.find(b"MZ"), page.find(b"PE\0\0"), digest), True)
    if nz:
        log("   first page head:" + hexdump(page[:0x200]))


def scan(log, pid, h, base, size, alloc, rtype, prot, patterns, st):
    """Scan one region; returns the number of bytes read."""
    is_exec = prot in EXEC
    name = st.name
    where = "region base=0x%x size=0x%x alloc=0x%x type=%s prot=%s" % (
        base, size, alloc, TYPE_NAME.get(rtype, hex(rtype)), PROT_NAME.get(prot, hex(prot)))
    pos, left, done = base, size, 0
    while left > 0:
        blob = read(h, pos, min(left, CHUNK + OVERLAP))
        if not blob:
            break
        used = len(blob) - OVERLAP if len(blob) > OVERLAP else len(blob)
        done += used
        p = 0
        while True:
            p = blob.find(b"PE\0\0", p)
            if p < 0 or p >= used:
                break
            info = pe_info(blob, p)
            addr = pos + p
            if info and addr not in st.pes:
                st.pes.add(addr)
                mz = find_mz(blob, p)
                mz_txt = "MZ@0x%x" % (pos + mz) if mz is not None else "no MZ header in front"
                log("pid=%d %s PE @0x%x (%s) %s | %s" % (pid, name, addr, mz_txt, where, info), True)
            p += 4
        for pat in patterns:
            seen = st.seen.setdefault(pat, set())
            cap = MAX_EXEC_HITS if is_exec else MAX_DATA_HITS
            p = 0
            while True:
                p = blob.find(pat, p)
                if p < 0 or p >= used or st.nhits[is_exec] >= cap:
                    break
                addr = pos + p
                if addr not in seen:
                    seen.add(addr)
                    if is_exec or st.baseline:
                        st.nhits[is_exec] += 1
                        ctx = printable(blob[max(0, p - 24):p + len(pat) + 40])
                        log("pid=%d %s %r %s @0x%x %s | %s" % (
                            pid, name, pat, "in exec region" if is_exec else "new", addr, where, ctx))
                        if is_exec and len(st.probes) < MAX_PROBES:
                            st.probes.append((addr, pat, blob[p:p + 40]))
                p += len(pat)
        pos += used
        left -= used
    return done


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    duration, interval, out_path, pat_arg, names_arg = sys.argv[1:]
    duration, interval = float(duration), float(interval) / 1000.0
    patterns = [] if pat_arg == "-" else [
        bytes.fromhex(p[4:]) if p.startswith("hex:") else p.encode("latin1") for p in pat_arg.split(",")]
    wanted = {n.lower() for n in names_arg.split(",")}
    out = open(out_path, "w", encoding="utf-8", newline="\n")
    mutex = threading.Lock()

    def log(msg, show=False):
        with mutex:
            line = "t=+%.2fs %s" % (now(), msg)
            out.write(line + "\n")
            out.flush()
        if show:
            print(line, flush=True)

    log("memloop start: duration=%.0fs interval=%.0fms procs=%s patterns=%s" % (
        duration, interval * 1000, ",".join(sorted(wanted)), [p.decode("latin1") for p in patterns]))
    log("note: MEM_IMAGE regions skipped; PE headers reported by address; exec regions reported when "
        "they appear; other pattern hits reported only when new after the first complete pass")

    def watcher():
        seen, next_poll = {}, 0.0
        while now() < duration:
            if now() >= next_poll:
                next_poll = now() + 0.1
                live = {pid: name for pid, name in processes() if name.lower() in wanted}
                for pid, name in seen.items():
                    if pid not in live:
                        log("pid=%d %s exited" % (pid, name), True)
                for pid, name in live.items():
                    if pid not in seen:
                        log("pid=%d %s started" % (pid, name), True)
                seen = live
            time.sleep(0.02)

    threading.Thread(target=watcher, daemon=True).start()
    print("memloop: лог пишется в %s, ключевые события выводятся сюда. Ожидание процессов: %s" % (
        out_path, ",".join(sorted(wanted))), flush=True)
    states, denied, beat = {}, set(), -1
    while now() < duration:
        tick_end = now() + interval
        if int(now() // 30) != beat:
            beat = int(now() // 30)
            print("t=+%.0fs работаю" % now(), flush=True)
        live = {pid: name for pid, name in processes() if name.lower() in wanted}
        for pid in list(states):
            if pid not in live:
                del states[pid]
        for pid, name in live.items():
            st = states.get(pid)
            if st is None:
                st = states[pid] = State(name)
            h = k32.OpenProcess(0x0410, False, pid)
            if not h:
                err = ctypes.get_last_error()
                if err != 87 and (pid, err) not in denied:   # 87: process gone; report each failure once
                    denied.add((pid, err))
                    log("pid=%d %s: OpenProcess failed, error %d (run elevated)" % (pid, name, err), True)
                    if err == 5:
                        print("НЕТ ПРАВ НА ЧТЕНИЕ ПАМЯТИ %s: запусти консоль от имени администратора. "
                              "Пока пишется только время запуска и выхода процессов." % name, flush=True)
                continue
            try:
                regions, mbi, addr, total = [], MEMORY_BASIC_INFORMATION(), 0, 0
                while k32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
                    base, size = mbi.BaseAddress or 0, mbi.RegionSize
                    addr = base + (size or 0x1000)
                    prot = mbi.Protect & 0xFF
                    if mbi.State != MEM_COMMIT or mbi.Protect & PAGE_GUARD or mbi.Type == MEM_IMAGE:
                        continue
                    if prot in READABLE and size <= MAX_REGION:
                        regions.append((base, size, mbi.AllocationBase or 0, mbi.Type, prot))
                        total += size
                # A small process is rescanned whole; a large one gets executable regions only.
                full = (st.total if st.total is not None else total) <= SMALL_LIMIT
                # 1. Report new executable regions and start tracking their allocations.
                for base, size, alloc, rtype, prot in regions:
                    if prot in EXEC:
                        key = (base, size, prot, rtype)
                        if key not in st.exec:
                            st.exec.add(key)
                            if st.exec_lines < MAX_EXEC_LINES and (size >= 0x10000 or read(h, base, 2) == b"MZ"):
                                st.exec_lines += 1
                                log("pid=%d %s exec region base=0x%x size=0x%x alloc=0x%x type=%s prot=%s head=%s" % (
                                    pid, name, base, size, alloc, TYPE_NAME.get(rtype, hex(rtype)),
                                    PROT_NAME.get(prot, hex(prot)), read(h, base, 16).hex()))
                        if size >= MIN_TRACK and alloc not in st.allocs and len(st.allocs) < MAX_TRACK:
                            st.allocs[alloc] = (None, 0)
                groups = {}
                for base, size, alloc, rtype, prot in regions:
                    if alloc in st.allocs:
                        groups.setdefault(alloc, []).append((base - alloc, size, prot))
                # 2. Re-read the first page of tracked allocations when due.
                due = [alloc for alloc, (_, when) in st.allocs.items() if alloc and now() >= when]
                for alloc in due[:8]:
                    first_page(log, pid, name, h, alloc, st)
                if st.probes and now() >= st.next_probe:
                    st.next_probe = now() + PROBE_EVERY
                    same, changed, gone = 0, 0, 0
                    for addr, pat, sample in st.probes:
                        cur = read(h, addr, len(sample))
                        if len(cur) != len(sample) or cur[:len(pat)] != pat:
                            gone += 1
                        elif cur != sample:
                            changed += 1
                        else:
                            same += 1
                    log("pid=%d %s persist check: %d module probes present unchanged, %d changed, %d gone" % (
                        pid, name, same, changed, gone), True)
                # 3. Scan.
                deadline, complete, exec_budget = now() + MAX_PASS, True, EXEC_BUDGET
                for base, size, alloc, rtype, prot in regions:
                    is_exec = prot in EXEC
                    key = (base, size, prot, rtype)
                    if not full:
                        if not is_exec or key in st.scanned:
                            continue
                        if exec_budget <= 0 or now() > deadline:
                            complete = False
                            break
                        st.scanned.add(key)
                        exec_budget -= scan(log, pid, h, base, size, alloc, rtype, prot, patterns, st)
                    else:
                        if now() > deadline:
                            complete = False
                            break
                        scan(log, pid, h, base, size, alloc, rtype, prot, patterns, st)
                if full and complete:
                    st.baseline = True
                for alloc, parts in groups.items():
                    parts.sort()
                    sig = tuple(parts)
                    if st.layout.get(alloc) != sig:
                        st.layout[alloc] = sig
                        log("pid=%d %s allocation 0x%x layout: %s" % (
                            pid, name, alloc, " ".join("+0x%x/0x%x/%s" % (
                                off, sz, PROT_NAME.get(pr, hex(pr))) for off, sz, pr in parts)))
                st.total = total
            finally:
                k32.CloseHandle(h)
        spent = now() - (tick_end - interval)
        if spent > interval:
            log("note: pass took %.2fs, longer than the interval" % spent)
        rest = tick_end - now()
        if rest > 0:
            time.sleep(rest)
    for pid, st in states.items():
        log("summary pid=%d %s: exec regions=%d PE headers=%d hits(exec/new)=[%d, %d] tracked allocations=%d" % (
            pid, st.name, len(st.exec), len(st.pes), st.nhits[1], st.nhits[0], len(st.allocs)), True)
    log("memloop done", True)
    out.close()
    print("wrote", out_path)


if __name__ == "__main__":
    main()
