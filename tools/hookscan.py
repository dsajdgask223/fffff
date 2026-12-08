"""In-game behaviour snapshot of a process, aimed at detection of injected code:
  * inline patches in loaded modules (executable sections, memory vs file)
  * threads whose start address is outside every loaded module
  * threads caught executing in memory no module backs, and return addresses
    into such memory on thread stacks
  * top-level windows: what the window thread executes right after it handled
    a WM_NULL message, and return addresses into unbacked memory on its stack
  * private executable memory, signature strings in private memory
  * TCP/UDP sockets owned by the process

usage: hookscan.py <proc.exe | pid> <out.txt> [signature ...]

Signatures are ASCII text, or hex bytes with a "hex:" prefix.
The target is only read, except that each of its threads is suspended for a
moment to take an instruction-pointer sample (SuspendThread / GetThreadContext
/ ResumeThread) and WM_NULL (a no-op message) is sent to its top-level windows.
Run elevated when the target is elevated.
Module comparison ignores base-relocation slots, slots that merely hold
module addresses and Windows' own retargeting of export thunks (section
"fothk" -> decision stubs in the tail page of the same module).
"""
import bisect
import ctypes
import os
import site
import socket
import struct
import sys
import time
from ctypes import wintypes

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
user32 = ctypes.WinDLL("user32", use_last_error=True)
iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
EXEC = {0x10, 0x20, 0x40, 0x80}
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
PROT_NAME = {0x01: "---", 0x02: "R--", 0x04: "RW-", 0x08: "WC-", 0x10: "--X", 0x20: "R-X", 0x40: "RWX", 0x80: "RCX"}
TYPE_NAME = {MEM_PRIVATE: "PRIVATE", MEM_MAPPED: "MAPPED", MEM_IMAGE: "IMAGE"}
BLOCK = 1 << 16
MAX_RUNS = 400
MAX_REGION = 256 << 20
SAMPLES = 12                 # instruction-pointer samples per thread
STACK_LIVE = 96 << 10        # stack bytes above rsp checked for return addresses
STACK_RECENT = 16 << 10      # stack bytes below rsp (frames that already returned)
WINDOW_PROBES = 40           # WM_NULL messages per window
MAX_PROBE_WINDOWS = 12       # windows probed with WM_NULL
CONTEXT_SIZE = 0x4D0
THREAD_ACCESS = 0x0040 | 0x0002 | 0x0008   # QUERY_INFORMATION | SUSPEND_RESUME | GET_CONTEXT
TCP_STATE = {2: "LISTEN", 3: "SYN_SENT", 5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT",
             9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
# modules whose code the game itself owns: patches here matter most
GAME_CODE = ("client.dll", "engine2.dll", "panorama.dll", "schemasystem.dll", "materialsystem2.dll",
             "inputsystem.dll", "soundsystem.dll", "networksystem.dll", "tier0.dll", "vstdlib.dll",
             "resourcesystem.dll", "datacache.dll", "rendersystem", "localize.dll", "vscript",
             "particle", "animgraphlib", "sceneutils", "steamnetworkingsockets")


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ThreadID", wintypes.DWORD),
                ("th32OwnerProcessID", wintypes.DWORD), ("tpBasePri", ctypes.c_long),
                ("tpDeltaPri", ctypes.c_long), ("dwFlags", wintypes.DWORD)]


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wintypes.DWORD), ("EntryPoint", ctypes.c_void_p)]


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
k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32First.restype = wintypes.BOOL
k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.restype = wintypes.BOOL
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.OpenThread.restype = wintypes.HANDLE
k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.SuspendThread.restype = wintypes.DWORD
k32.SuspendThread.argtypes = [wintypes.HANDLE]
k32.ResumeThread.restype = wintypes.DWORD
k32.ResumeThread.argtypes = [wintypes.HANDLE]
k32.GetThreadContext.restype = wintypes.BOOL
k32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
k32.K32EnumProcessModulesEx.restype = wintypes.BOOL
k32.K32EnumProcessModulesEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
k32.K32GetModuleInformation.restype = wintypes.BOOL
k32.K32GetModuleInformation.argtypes = [wintypes.HANDLE, wintypes.HMODULE, ctypes.POINTER(MODULEINFO), wintypes.DWORD]
k32.K32GetModuleFileNameExW.restype = wintypes.DWORD
k32.K32GetModuleFileNameExW.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                               ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
ntdll.NtQueryInformationThread.restype = ctypes.c_long
ntdll.NtQueryInformationThread.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p,
                                           ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
ENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.EnumWindows.argtypes = [ENUMPROC, wintypes.LPARAM]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
user32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                       wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]


def process_names():
    """pid -> exe name for every process."""
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    entry, out = PROCESSENTRY32W(), {}
    entry.dwSize = ctypes.sizeof(entry)
    ok = k32.Process32FirstW(snap, ctypes.byref(entry))
    while ok:
        out[entry.th32ProcessID] = entry.szExeFile
        ok = k32.Process32NextW(snap, ctypes.byref(entry))
    k32.CloseHandle(snap)
    return out


def read(h, addr, size):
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


def modules_of(h):
    arr = (wintypes.HMODULE * 4096)()
    needed = wintypes.DWORD(0)
    out = []
    if k32.K32EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(needed), 0x03):   # LIST_MODULES_ALL
        for i in range(needed.value // ctypes.sizeof(wintypes.HMODULE)):
            mi, path = MODULEINFO(), ctypes.create_unicode_buffer(1024)
            if k32.K32GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)) and \
                    k32.K32GetModuleFileNameExW(h, arr[i], path, 1024):
                out.append((mi.lpBaseOfDll or 0, mi.SizeOfImage, os.path.basename(path.value), path.value))
    return sorted(out)


def return_site(before):
    """Do the 8 bytes stored before a code address look like a call instruction?"""
    b = before
    if b[2] == 0xE8:                                             # call rel32
        return True
    if b[1] == 0xFF and (b[2] in (0x15, 0x25) or 0x90 <= b[2] <= 0x97):   # call [rip+d32], call [r+d32]
        return True
    if b[4] == 0xFF and (0x50 <= b[5] <= 0x57 or b[5] == 0x14):          # call [r+d8], call [r+r*s]
        return True
    if b[5] == 0xFF and (0xD0 <= b[6] <= 0xD7 or 0x10 <= b[6] <= 0x17):  # call r, call [r]
        return True
    return (b[4] & 0xF0) == 0x40 and b[5] == 0xFF and 0xD0 <= b[6] <= 0xD7  # call r8-r15


class Proc:
    """Everything known about the target: modules, unbacked executable memory, small caches."""

    def __init__(self, h):
        self.h = h
        self.mods = modules_of(h)
        self.bases = [m[0] for m in self.mods]
        self.ends = [m[0] + m[1] for m in self.mods]
        self.exec = []        # committed executable ranges not backed by an image: (start, end, type, alloc, prot)
        self.groups = {}      # private executable allocations: alloc -> [exec bytes, protections, head]
        mbi, addr = MEMORY_BASIC_INFORMATION(), 0
        while k32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            base, size = mbi.BaseAddress or 0, mbi.RegionSize
            addr = base + (size or 0x1000)
            prot = mbi.Protect & 0xFF
            if mbi.State != MEM_COMMIT or mbi.Protect & 0x100:
                continue
            alloc = mbi.AllocationBase or base
            if prot in EXEC and mbi.Type != MEM_IMAGE:
                self.exec.append((base, base + size, mbi.Type, alloc, PROT_NAME[prot]))
            if prot in EXEC and mbi.Type == MEM_PRIVATE:
                g = self.groups.setdefault(alloc, [0, set(), None])
                g[0] += size
                g[1].add(PROT_NAME[prot])
                g[2] = g[2] or read(h, base, 16).hex()
        self.exec.sort()
        self.starts = [r[0] for r in self.exec]
        self.pages = {}

    def module_of(self, addr):
        i = bisect.bisect_right(self.bases, addr) - 1
        return (self.mods[i][2], addr - self.mods[i][0]) if i >= 0 and addr < self.ends[i] else None

    def unbacked(self, addr):
        i = bisect.bisect_right(self.starts, addr) - 1
        if i >= 0 and addr < self.exec[i][1]:
            r = self.exec[i]
            return "%s 0x%x (alloc 0x%x, %s)" % (TYPE_NAME[r[2]], addr, r[3], r[4])
        return None

    def describe(self, addr):
        """(kind, text) for an address: module:NAME, unbacked, free or unknown."""
        m = self.module_of(addr)
        if m:
            return "module:" + m[0], "%s+0x%x" % m
        u = self.unbacked(addr)
        if u:
            return "unbacked", u
        mbi = MEMORY_BASIC_INFORMATION()
        if k32.VirtualQueryEx(self.h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)) and mbi.State == MEM_COMMIT:
            prot = mbi.Protect & 0xFF
            kind = "unbacked" if prot in EXEC and mbi.Type != MEM_IMAGE else "data"
            return kind, "%s 0x%x (%s)" % (TYPE_NAME.get(mbi.Type, hex(mbi.Type)), addr, PROT_NAME.get(prot, "?"))
        return "free", "free 0x%x" % addr

    def before(self, addr):
        """The 8 bytes at addr-7 .. addr, cached; zeros when unreadable."""
        key = (addr - 7) & ~7
        if key not in self.pages:
            self.pages[key] = read(self.h, key, 8) if len(self.pages) < 20000 else b""
        return self.pages[key] or b"\0" * 8


def section_diffs(p, base, name, s, relocs, out, tally):
    """Compare one executable section with the file; report runs of differing bytes."""
    h = p.h
    va, vsize = s.VirtualAddress, s.Misc_VirtualSize
    raw = s.get_data()
    expected = raw[:vsize] if len(raw) >= vsize else raw + b"\0" * (vsize - len(raw))
    mem = bytearray(read(h, base + va, vsize))
    n = min(len(mem), len(expected))
    if n < vsize:
        out.write("  %s rva 0x%x: only 0x%x of 0x%x bytes readable\n" % (name, va, n, vsize))

    def relocated(i):   # byte i belongs to a DIR64 fixup slot
        j = bisect.bisect_right(relocs, i) - 1
        return j >= 0 and i < relocs[j] + 8

    def pointer_slots(i, stop):   # differing bytes are only 8-byte slots holding module addresses
        if (base + va + i) % 8 or (stop - i) % 8:
            return False
        for k in range(i, stop, 8):
            v, = struct.unpack_from("<Q", mem, k)
            if not p.module_of(v):
                return False
        return True

    def patch(i, stop):
        """Classify a changed run: a jump/call target, a pointer, a Windows thunk or plain bytes."""
        for d in range(1, 5):                      # only the displacement of a jmp rel32 changed?
            j = i - d
            if j < 0 or mem[j] != 0xE9 or expected[j] != 0xE9 or stop > j + 5:
                continue
            t = base + va + j + 5 + struct.unpack_from("<i", mem, j + 1)[0]
            mbi = MEMORY_BASIC_INFORMATION()
            if k32.VirtualQueryEx(h, t, ctypes.byref(mbi), ctypes.sizeof(mbi)) and mbi.Type == MEM_IMAGE:
                k = bisect.bisect_left(p.bases, mbi.AllocationBase or 0)
                if k < len(p.bases) and p.bases[k] == (mbi.AllocationBase or 0) and t >= p.ends[k]:
                    return "thunk", ""            # Windows retargeted it to the stubs that follow an image
            return p.describe(t)[0], "jmp %s" % p.describe(t)[1]
        b = bytes(mem[i:i + 16])
        if b[0] in (0xE9, 0xE8):
            t = base + va + i + 5 + struct.unpack_from("<i", b, 1)[0]
            return p.describe(t)[0], "%s %s" % ("jmp" if b[0] == 0xE9 else "call", p.describe(t)[1])
        if b[0] == 0xEB:
            return p.describe(base + va + i + 2 + struct.unpack_from("<b", b, 1)[0])
        for pre in (b"\xff\x25", b"\x48\xff\x25", b"\x49\xff\x25"):
            if b.startswith(pre):
                slot = base + va + i + len(pre) + 4 + struct.unpack_from("<i", b, len(pre))[0]
                q = read(h, slot, 8)
                kind, text = p.describe(struct.unpack("<Q", q)[0]) if len(q) == 8 else ("data", "unreadable slot")
                return kind, "jmp [0x%x] -> %s" % (slot, text)
        if b[0] in (0x48, 0x49) and 0xB8 <= b[1] <= 0xBF:
            return p.describe(struct.unpack_from("<Q", b, 2)[0])
        if (base + va + i) % 8 == 0 and stop - i >= 8:    # a pointer stored in an executable section
            kind, text = p.describe(struct.unpack_from("<Q", b, 0)[0])
            if kind != "free":
                return kind, "ptr %s" % text
        return "other", ""

    pos = found = slots = thunks = 0
    while pos < n:
        end = min(n, pos + BLOCK)
        if bytes(mem[pos:end]) != expected[pos:end]:
            a, b = bisect.bisect_left(relocs, pos), bisect.bisect_left(relocs, end)
            if a < b:
                m2, e2 = bytearray(mem[pos:end]), bytearray(expected[pos:end])
                for r in relocs[a:b]:
                    m2[r - pos:r - pos + 8] = e2[r - pos:r - pos + 8] = b"\0" * 8
                if m2 == e2:
                    pos = end
                    continue
            i = pos
            while i < end:
                if mem[i] != expected[i] and not relocated(i):
                    j, same = i, 0
                    while j < end and same < 16:
                        same = same + 1 if mem[j] == expected[j] else 0
                        j += 1
                    stop = j - same
                    if any(mem[k] != expected[k] and not relocated(k) for k in range(i, stop)):
                        if pointer_slots(i, stop):
                            slots += 1
                        elif i:
                            kind, text = patch(i, stop)
                            if kind == "thunk":
                                thunks += 1
                            else:
                                found += 1
                                tally[kind] = tally.get(kind, 0) + 1
                                if found <= MAX_RUNS:
                                    out.write("  %-20s rva=0x%08x len=%-4d now=%s file=%s  %s\n" % (
                                        name, va + i, stop - i, bytes(mem[i:i + 12]).hex(),
                                        expected[i:i + 12].hex(), text))
                    i = j
                else:
                    i += 1
        pos = end
    if found > MAX_RUNS:
        out.write("  ... %d more runs not shown\n" % (found - MAX_RUNS))
    return found, slots, thunks


def compare_module(p, base, path, out):
    name = os.path.basename(path)
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    except (OSError, pefile.PEFormatError) as e:
        return "unreadable (%s)" % e
    all_relocs = sorted(ent.rva for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ())
                        for ent in blk.entries if ent.type == 10)
    found = slots = thunks = 0
    tally = {}
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            lo, hi = s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize
            a, b = bisect.bisect_left(all_relocs, lo), bisect.bisect_left(all_relocs, hi)
            f, sl, th = section_diffs(p, base, s.Name.rstrip(b"\0").decode("latin1") or "?", s,
                                      [r - lo for r in all_relocs[a:b]], out, tally)
            found, slots, thunks = found + f, slots + sl, thunks + th
    return found, slots, thunks, tally


def thread_ids(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)
    te, out = THREADENTRY32(), []
    te.dwSize = ctypes.sizeof(te)
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            out.append(te.th32ThreadID)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)
    return out


class Thread:
    def __init__(self, tid):
        self.tid, self.h, self.start = tid, k32.OpenThread(THREAD_ACCESS, False, tid), 0
        t = self.h or k32.OpenThread(0x0040, False, tid)   # QUERY_INFORMATION is enough for the start address
        if t:
            s = ctypes.c_void_p()
            if ntdll.NtQueryInformationThread(t, 9, ctypes.byref(s), 8, None) == 0:
                self.start = s.value or 0
            if t != self.h:
                k32.CloseHandle(t)

    def sample(self, p, stack=False):
        """Suspend the thread for a moment and read its instruction and stack pointers.

        With stack=True the stack is scanned afterwards, while the thread runs again.
        """
        if not self.h or k32.SuspendThread(self.h) == 0xFFFFFFFF:
            return None
        try:
            buf = ctypes.create_string_buffer(CONTEXT_SIZE + 16)
            ctx = (ctypes.c_char * CONTEXT_SIZE).from_address((ctypes.addressof(buf) + 15) & ~15)
            struct.pack_into("<I", ctx, 0x30, 0x100003)     # CONTEXT_CONTROL | CONTEXT_INTEGER
            if not k32.GetThreadContext(self.h, ctypes.cast(ctx, ctypes.c_void_p)):
                return None
            rip, rsp = struct.unpack_from("<Q", ctx, 0xF8)[0], struct.unpack_from("<Q", ctx, 0x98)[0]
        finally:
            k32.ResumeThread(self.h)
        return rip, stack_pointers(p, rsp, STACK_LIVE, STACK_RECENT) if stack and rip and rsp else None


def stack_pointers(p, rsp, live_bytes, recent_bytes):
    """Return-address-looking values into unbacked memory, above rsp (live) and below it (recent)."""
    mbi, live, recent = MEMORY_BASIC_INFORMATION(), [], []
    if not k32.VirtualQueryEx(p.h, rsp, ctypes.byref(mbi), ctypes.sizeof(mbi)) or mbi.State != MEM_COMMIT \
            or mbi.Protect & 0x100 or mbi.Protect & 0xFF not in READABLE:
        return live, recent
    lo = max(rsp - recent_bytes, mbi.BaseAddress or 0)          # stack region containing rsp
    hi = min(rsp + live_bytes, (mbi.BaseAddress or 0) + mbi.RegionSize)
    data = read(p.h, lo, hi - lo)
    for off, (v,) in enumerate(struct.iter_unpack("<Q", data[:len(data) // 8 * 8])):
        if 0x10000 < v < 0x7FFFFFFF0000 and p.unbacked(v) and return_site(p.before(v)):
            (recent if lo + off * 8 < rsp else live).append((lo + off * 8, v))
    return live, recent


def threads_report(p, pid, out):
    threads = [Thread(t) for t in thread_ids(pid)]
    for n in range(SAMPLES):
        for t in threads:
            s = t.sample(p, n < 3)                 # full stack scan on the first samples only
            if not s:
                continue
            rip, stacks = s
            t.hits = getattr(t, "hits", 0) + 1
            if p.unbacked(rip):
                t.rips = getattr(t, "rips", [])
                if rip not in t.rips and len(t.rips) < 4:
                    t.rips.append(rip)
            if stacks:
                live, recent = stacks
                t.live = getattr(t, "live", {})
                t.recent = getattr(t, "recent", {})
                for slot, v in live:
                    t.live.setdefault(v, slot)
                for slot, v in recent:
                    t.recent.setdefault(v, slot)
    outside = caught = onstack = 0
    inside = {}
    for t in threads:
        m = p.module_of(t.start) if t.start else None
        outside += bool(t.start and not m)
        caught += bool(getattr(t, "rips", None))
        onstack += bool(getattr(t, "live", None))
        if m:
            inside[m[0]] = inside.get(m[0], 0) + 1
    out.write("  %d threads; %d start outside every module; %d were caught executing in unbacked memory; "
              "%d hold live return addresses into unbacked memory\n" % (len(threads), outside, caught, onstack))
    out.write("  start addresses inside modules: %s\n" % ", ".join(
        "%s:%d" % kv for kv in sorted(inside.items(), key=lambda kv: -kv[1])))
    for t in threads:
        if not (t.start and not p.module_of(t.start)) and not getattr(t, "rips", None) and \
                not getattr(t, "live", None) and not getattr(t, "recent", None):
            continue
        out.write("  tid %6d (%d samples): start %s%s\n" % (
            t.tid, getattr(t, "hits", 0), p.describe(t.start)[1] if t.start else "unknown",
            (", head=%s" % read(p.h, t.start, 16).hex()) if t.start and not p.module_of(t.start) else ""))
        for rip in getattr(t, "rips", []):
            out.write("      executing at %s, head=%s\n" % (p.describe(rip)[1], read(p.h, rip, 16).hex()))
        for what in ("live", "recent"):
            for v, slot in list(getattr(t, what, {}).items())[:4]:
                out.write("      %s return address %s (stack 0x%x, called by %s)\n" % (
                    what, p.describe(v)[1], slot, p.before(v)[:7].hex()))
        if len(getattr(t, "recent", {})) > 4:
            out.write("      ... %d more recent return addresses\n" % (len(t.recent) - 4))
    return threads


def windows_report(p, pid, out):
    wins = []

    def cb(hwnd, _):
        owner, tid = wintypes.DWORD(), wintypes.DWORD()
        tid = user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            cls, title = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls, 256)
            user32.GetWindowTextW(hwnd, title, 256)
            wins.append((hwnd, cls.value, title.value, tid))
        return True

    user32.EnumWindows(ENUMPROC(cb), 0)
    out.write("  %d top-level windows\n" % len(wins))
    for n, (hwnd, cls, title, tid) in enumerate(wins):
        if n and n % MAX_PROBE_WINDOWS == 0:
            break
        out.write("  hwnd 0x%x thread %d class=%s title=%r\n" % (hwnd, tid, cls, title[:48]))
        t = Thread(tid)
        if not t.h:
            out.write("      thread not accessible\n")
            continue
        seen = {}      # return address into unbacked memory -> "before" or "after"

        def snapshot():
            s = t.sample(p, True)
            if not s:
                return None
            rip, (live, recent) = s[0], s[1] or ((), ())
            return rip, [v for _, v in live], [v for _, v in recent]

        executing, delivered, timeouts = [], 0, 0
        first = snapshot()
        for v in (first[1] + first[2]) if first else ():
            seen[v] = "before"
        for _ in range(WINDOW_PROBES):
            if not user32.SendMessageTimeoutW(hwnd, 0, 0, 0, 8, 250, None):   # WM_NULL, SMTO_NOTIMEOUTIFNOTHUNG
                timeouts += 1
                if timeouts >= 3:
                    break
                continue
            delivered += 1
            s = snapshot()
            if not s:
                break
            if p.unbacked(s[0]) and s[0] not in executing:
                executing.append(s[0])
            for v in s[1] + s[2]:
                seen.setdefault(v, "after")
        k32.CloseHandle(t.h)
        after = [v for v, w in seen.items() if w == "after"]
        out.write("      WM_NULL: %d delivered, %d timed out; caught executing unbacked code %d times; "
                  "return addresses into unbacked memory on this thread's stack: %d seen before the messages, "
                  "%d more right after\n" % (delivered, timeouts, len(executing),
                                              len(seen) - len(after), len(after)))
        for rip in executing:
            out.write("          executing at %s, head=%s\n" % (p.describe(rip)[1], read(p.h, rip, 16).hex()))
        for v in (after + [x for x, w in seen.items() if w == "before"])[:6]:
            out.write("          return address %s (%s, called by %s)\n" % (
                p.describe(v)[1], seen[v], p.before(v)[:7].hex()))


def sockets_of(pid, names, out):
    def ip(v):
        return socket.inet_ntoa(struct.pack("<I", v))

    size, rows, listed = wintypes.DWORD(0), [], 0
    iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)   # AF_INET, TCP_TABLE_OWNER_PID_ALL
    buf = ctypes.create_string_buffer(max(size.value, 4))
    if size.value and iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) == 0:
        count, = struct.unpack_from("<I", buf, 0)
        rows = [struct.unpack_from("<IIIIII", buf, 4 + i * 24) for i in range(count)]
    for state, la, lp, ra, rp, owner in rows:
        if owner != pid:
            continue
        listed += 1
        lp, rp = socket.ntohs(lp & 0xFFFF), socket.ntohs(rp & 0xFFFF)
        peer = [names.get(o, "?") for st, a, p_, b, q, o in rows if (a, p_, b, q) == (ra, rp, la, lp) and o != pid]
        out.write("  tcp %s:%d -> %s:%d %-11s peer=%s\n" % (ip(la), lp, ip(ra), rp, TCP_STATE.get(state, state),
                                                          peer[0] if peer else "-"))
    size = wintypes.DWORD(0)
    iphlp.GetExtendedUdpTable(None, ctypes.byref(size), False, 2, 1, 0)   # UDP_TABLE_OWNER_PID
    if size.value:
        buf = ctypes.create_string_buffer(max(size.value, 4))
        if iphlp.GetExtendedUdpTable(buf, ctypes.byref(size), False, 2, 1, 0) == 0:
            count, = struct.unpack_from("<I", buf, 0)
            for i in range(count):
                la, lp, owner = struct.unpack_from("<III", buf, 4 + i * 12)
                if owner == pid:
                    listed += 1
                    out.write("  udp %s:%d\n" % (ip(la), socket.ntohs(lp & 0xFFFF)))
    out.write("  %d sockets listed\n" % listed)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sigs = [(a[4:] if a.startswith("hex:") else a, bytes.fromhex(a[4:]) if a.startswith("hex:") else a.encode("latin1"))
            for a in sys.argv[3:]]
    names = process_names()
    me = os.getpid()
    want = sys.argv[1].lower()
    pids = sorted(p for p, n in names.items() if p != me and (str(p) == want or n.lower() == want))
    if not pids:
        sys.exit("process not found")
    pid = pids[0]
    h = k32.OpenProcess(0x0410, False, pid)   # QUERY_INFORMATION | VM_READ
    if not h:
        sys.exit("OpenProcess failed, error %d (run elevated)" % ctypes.get_last_error())
    t0 = time.time()
    out = open(sys.argv[2], "w", encoding="utf-8", newline="\n")
    p = Proc(h)
    out.write("pid %d, %d modules, scan started %s\n" % (pid, len(p.mods), time.strftime("%H:%M:%S")))

    out.write("\n== executable sections of loaded modules compared with files on disk\n")
    changed, clean, thunky = [], [], 0
    for base, size, name, path in p.mods:
        n = compare_module(p, base, path, out)
        if isinstance(n, str):
            changed.append((name, 0, {}, n))
        elif n[0]:
            changed.append((name, n[0], n[3], ""))
            if n[2]:
                thunky += 1
        else:
            clean.append(name)
            if n[2]:
                thunky += 1
    out.write("  %d modules identical to their files (ignoring relocations, pointer slots and Windows' own "
              "thunk retargeting, seen in %d modules); %d differ:\n" % (len(clean), thunky, len(changed)))
    for name, n, tally, note in changed:
        out.write("  %-28s %s%s\n" % (name, note or ("%d runs -> %s" % (n, ", ".join(
            "%s:%d" % kv for kv in sorted(tally.items(), key=lambda kv: -kv[1])) or "no decodable target")),
            "   <-- game code" if name.lower().startswith(GAME_CODE) else ""))
    out.write("  clean: %s\n" % ", ".join(clean))

    out.write("\n== threads\n")
    threads_report(p, pid, out)
    out.write("\n== top-level windows\n")
    windows_report(p, pid, out)

    out.write("\n== private memory: executable allocations (>= 64 KiB) and signature hits\n")
    hits = {}
    mbi, addr = MEMORY_BASIC_INFORMATION(), 0
    while k32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
        base, size = mbi.BaseAddress or 0, mbi.RegionSize
        addr = base + (size or 0x1000)
        prot = mbi.Protect & 0xFF
        if not sigs or mbi.State != MEM_COMMIT or mbi.Type != MEM_PRIVATE or mbi.Protect & 0x100 \
                or prot not in READABLE or size > MAX_REGION:
            continue
        alloc, data = mbi.AllocationBase or base, read(h, base, size)
        for label, sig in sigs:
            i = data.find(sig)
            while i >= 0:
                rec = hits.setdefault((label, alloc), [0, base + i, False])
                rec[0] += 1
                rec[2] = rec[2] or p.unbacked(base + i) is not None
                i = data.find(sig, i + 1)
    for n, (label, sig) in enumerate(sigs):
        for (lab, alloc), (count, first, has_exec) in sorted(hits.items(), key=lambda kv: (kv[1][1], kv[0][1])):
            if lab == label:
                out.write("  sig %-28r x%-5d first at 0x%x, allocation 0x%x%s\n" % (
                    label, count, first, alloc, " (has executable pages)" if has_exec else ""))
        if not any(lab == label for lab, _ in hits):
            out.write("  sig %-28r not found in private memory\n" % label)
    big = sorted(((a, g) for a, g in p.groups.items() if g[0] >= 0x10000), key=lambda kv: -kv[1][0])
    for alloc, (size, prots, head) in big[:40]:
        out.write("  alloc 0x%016x exec=%#-10x prots=%-12s head=%s\n" % (alloc, size, ",".join(sorted(prots)), head))
    out.write("  %d allocations with executable private memory (%d of them >= 64 KiB), %.1f MiB\n" % (
        len(p.groups), len(big), sum(g[0] for g in p.groups.values()) / 1048576.0))
    out.write("  unbacked executable memory in total (private + mapped): %.1f MiB in %d ranges\n" % (
        sum(r[1] - r[0] for r in p.exec) / 1048576.0, len(p.exec)))

    out.write("\n== TCP/UDP sockets owned by the process\n")
    sockets_of(pid, names, out)
    out.write("\nscan took %.1f s\n" % (time.time() - t0))
    out.close()
    k32.CloseHandle(h)
    print("wrote", sys.argv[2])


if __name__ == "__main__":
    main()
