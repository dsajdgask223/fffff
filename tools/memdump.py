"""Dump a manually mapped module from a running process and rebuild a PE header
around it for static analysis.

usage: memdump.py <proc.exe> <out_dir>

The module is located by its code signature at the start of an executable private
region (fallback: a text signature inside a large executable private region). The
whole allocation is copied out. Three files are written: the raw memory image, a
PE whose header and section table are rebuilt from the memory region layout, and
the list of modules loaded in the target (to resolve absolute pointers).
Read-only for the target process; run elevated when the target is elevated.
The output is for static analysis: imports are already resolved and the original
header is not there.
"""
import ctypes
import os
import re
import struct
import sys
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPMODULE = 0x8
TH32CS_SNAPMODULE32 = 0x10
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_GUARD = 0x100
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
EXEC = {0x10, 0x20, 0x40, 0x80}
CHUNK = 8 << 20
MIN_MODULE = 1 << 20

CODE_SIG = bytes.fromhex("4883ec28488d0df553e301488d156ea7")  # first bytes of the code section
TEXT_SIG = b"Octarine: Additional data"

# protection -> (section name, IMAGE_SCN_* flags)
BY_PROT = {0x02: (".rdata", 0x40000040), 0x04: (".data", 0xC0000040), 0x08: (".data", 0xC0000040),
           0x20: (".text", 0x60000020), 0x40: (".rwx", 0xE0000020), 0x80: (".rwx", 0xE0000020)}


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
                ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
                ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
                ("szModule", wintypes.WCHAR * 256), ("szExePath", wintypes.WCHAR * 260)]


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
k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
k32.Module32FirstW.restype = wintypes.BOOL
k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
k32.Module32NextW.restype = wintypes.BOOL
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                               ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


def pids_named(name):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    out, me = [], os.getpid()
    ok = k32.Process32FirstW(snap, ctypes.byref(entry))
    while ok:
        if entry.szExeFile.lower() == name.lower() and entry.th32ProcessID != me:
            out.append(entry.th32ProcessID)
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


def regions(h):
    """Committed regions as (base, size, allocation base, type, protection)."""
    out, mbi, addr = [], MEMORY_BASIC_INFORMATION(), 0
    while k32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
        base, size = mbi.BaseAddress or 0, mbi.RegionSize
        addr = base + (size or 0x1000)
        if mbi.State == MEM_COMMIT and not mbi.Protect & PAGE_GUARD:
            out.append((base, size, mbi.AllocationBase or 0, mbi.Type, mbi.Protect & 0xFF))
    return out


def find_module(h, regs):
    """Allocation base of the module, by the code signature or by the text signature."""
    execs = [r for r in regs if r[2] and r[3] == MEM_PRIVATE and r[4] in EXEC]
    for base, size, alloc, _, _ in execs:
        if read(h, base, len(CODE_SIG)) == CODE_SIG:
            return alloc, "code signature at the start of region 0x%x" % base
    for base, size, alloc, _, _ in execs:
        if size >= MIN_MODULE:
            i = read(h, base, size).find(TEXT_SIG)
            if i >= 0:
                return alloc, "text signature at 0x%x" % (base + i)
    return None, None


def dump(h, start, end, regs):
    image = bytearray(end - start)
    for base, size, alloc, _, prot in regs:
        if alloc != start or base < start or base + size > end or prot not in READABLE:
            continue
        pos = base
        while pos < base + size:
            data = read(h, pos, min(CHUNK, base + size - pos))
            image[pos - start:pos - start + len(data)] = data
            pos += max(len(data), 0x1000)
    return image


def runtime_function_run(image, ranges):
    """Longest run of sorted RUNTIME_FUNCTION entries whose code lies in the executable sections."""
    size = len(image)
    lo_code, hi_code = min(r[0] for r in ranges), max(r[1] for r in ranges)

    def in_code(b, e):
        return any(lo <= b and e <= hi for lo, hi in ranges)

    best_run, best_off, run, run_off, prev = 0, 0, 0, 0, -1
    off = 0x1000
    while off <= size - 12:
        b = image[off] | (image[off + 1] << 8) | (image[off + 2] << 16) | (image[off + 3] << 24)
        if b > prev and lo_code <= b < hi_code:
            e, u = struct.unpack_from("<II", image, off + 4)
            if b < e <= hi_code and in_code(b, e) and 0x1000 <= u < size and u % 4 == 0:
                if run == 0:
                    run_off = off
                run, prev = run + 1, b
                off += 12          # entries follow each other at 12-byte steps
                continue
        if run > best_run:
            best_run, best_off = run, run_off
        run, prev = 0, -1
        off += 4
    if run > best_run:
        best_run, best_off = run, run_off
    return best_run, best_off


def rebuild_pe(image, base, parts):
    """PE32+ file around the memory image: one section per region, raw offsets = RVAs."""
    sections, names = [], {}
    for off, size, prot in parts:
        if off == 0:               # the first page is the header page
            if size <= 0x1000:
                continue
            off, size = 0x1000, size - 0x1000
        name, flags = BY_PROT.get(prot, (".rdata", 0x40000040))
        names[name] = names.get(name, 0) + 1
        if names[name] > 1:
            name = (name + str(names[name]))[:8]
        sections.append((name.encode("ascii"), off, size, flags))

    code = [(off, off + size) for _, off, size, flags in sections if flags & 0x20000000]
    run, rva = runtime_function_run(image, code)
    exception_dir = (rva, run * 12) if run >= 64 else None

    e_lfanew = 0x40
    header = bytearray(0x1000)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, e_lfanew)
    pe = e_lfanew
    header[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, pe + 4, 0x8664, len(sections), int(time.time()), 0, 0, 0xF0, 0x2022)
    opt = pe + 24
    struct.pack_into("<HBB", header, opt, 0x20B, 14, 29)
    struct.pack_into("<III", header, opt + 4, sum(s for _, o, s, p in sections if p & 0x20000000),
                     sum(s for _, o, s, p in sections if not p & 0x20000000), 0)
    struct.pack_into("<II", header, opt + 16, 0, 0x1000)                  # entry point unknown, BaseOfCode
    struct.pack_into("<Q", header, opt + 24, base)                        # ImageBase = where it was mapped
    struct.pack_into("<II", header, opt + 32, 0x1000, 0x1000)             # Section/FileAlignment
    struct.pack_into("<HHHHHH", header, opt + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIIHH", header, opt + 56, len(image), 0x1000, 0, 2, 0)   # SizeOfImage, headers, checksum, subsystem
    struct.pack_into("<QQQQ", header, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", header, opt + 104, 0, 16)
    if exception_dir:
        struct.pack_into("<II", header, opt + 112 + 3 * 8, exception_dir[0], exception_dir[1])
    sh = opt + 0xF0
    for i, (name, off, size, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", header, sh + i * 40, name, size, off, size, off, 0, 0, 0, 0, flags)
    return bytes(header) + bytes(image[0x1000:]), sections, exception_dir


def modules_of(pid, out_path):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    lines, entry = [], MODULEENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    ok = k32.Module32FirstW(snap, ctypes.byref(entry))
    while ok:
        base = ctypes.cast(entry.modBaseAddr, ctypes.c_void_p).value or 0
        lines.append("0x%016x  size=0x%08x  %s  %s\n" % (base, entry.modBaseSize, entry.szModule, entry.szExePath))
        ok = k32.Module32NextW(snap, ctypes.byref(entry))
    k32.CloseHandle(snap)
    open(out_path, "w", encoding="utf-8", newline="\n").writelines(lines)
    return len(lines)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    out_dir = sys.argv[2]
    found = None
    for pid in pids_named(sys.argv[1]):
        h = k32.OpenProcess(0x0410, False, pid)   # QUERY_INFORMATION | VM_READ
        if not h:
            print("pid %d: OpenProcess failed, error %d (run elevated)" % (pid, ctypes.get_last_error()))
            continue
        try:
            regs = regions(h)
            alloc, how = find_module(h, regs)
            if alloc:
                found = (pid, h, alloc, how, regs)
                break
        finally:
            if not alloc:
                k32.CloseHandle(h)
    if not found:
        sys.exit("module not found: is the process running with the module loaded?")
    pid, h, alloc, how, regs = found
    try:
        parts = sorted((base - alloc, size, prot) for base, size, a, _, prot in regs if a == alloc)
        end = max(off + size for off, size, _ in parts)
        image = dump(h, alloc, alloc + end, regs)
    finally:
        k32.CloseHandle(h)

    stamp = re.search(rb"Build Time: ([^\x00]{8,40})", bytes(image))
    try:
        built = time.strftime("%Y-%m-%d_%H-%M-%S", time.strptime(
            " ".join(stamp.group(1).decode("ascii").split()), "%b %d %Y %H:%M:%S"))
    except (AttributeError, ValueError):
        built = "unknown"
    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.join(out_dir, "octarine_module_" + built)
    open(stem + ".raw.bin", "wb").write(image)
    pe, sections, exception_dir = rebuild_pe(image, alloc, parts)
    open(stem + ".rebuilt.dll", "wb").write(pe)
    nmods = modules_of(pid, os.path.join(out_dir, "modules.txt"))

    print("pid %d, found by %s" % (pid, how))
    print("allocation 0x%x, image size 0x%x (%.1f MiB), build %s" % (alloc, end, end / 1048576.0, built))
    print("regions of the allocation:")
    for off, size, prot in parts:
        print("  +0x%08x  size=0x%08x  prot=0x%02x" % (off, size, prot))
    print("sections written:")
    for name, off, size, flags in sections:
        print("  %-8s rva=0x%08x size=0x%08x flags=0x%08x" % (name.decode("ascii"), off, size, flags))
    print("exception directory: " + ("rva=0x%x size=0x%x (%d functions)" % (exception_dir[0], exception_dir[1], exception_dir[1] // 12)
                                     if exception_dir else "not located, left empty"))
    print("wrote %s, %s, modules.txt (%d modules)" % (stem + ".raw.bin", stem + ".rebuilt.dll", nmods))


if __name__ == "__main__":
    main()
