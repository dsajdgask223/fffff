"""Show memory of a running process at an address: region info, owning module,
hex dump, and disassembly when the page is executable.

usage: mempeek.py <proc.exe> <hex_addr> [length]

Read-only for the target; run elevated when the target is elevated.
"""
import bisect
import ctypes
import os
import site
import sys
from ctypes import wintypes

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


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
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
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

PROT = {0x01: "---", 0x02: "R--", 0x04: "RW-", 0x08: "WC-", 0x10: "--X", 0x20: "R-X", 0x40: "RWX", 0x80: "RCX"}
TYPE = {0x20000: "PRIVATE", 0x40000: "MAPPED", 0x1000000: "IMAGE"}

proc, addr = sys.argv[1].lower(), int(sys.argv[2], 16)
length = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x80
snap = k32.CreateToolhelp32Snapshot(0x2, 0)
entry, pid = PROCESSENTRY32W(), None
entry.dwSize = ctypes.sizeof(entry)
ok = k32.Process32FirstW(snap, ctypes.byref(entry))
while ok:
    if entry.szExeFile.lower() == proc and entry.th32ProcessID != os.getpid():
        pid = entry.th32ProcessID
    ok = k32.Process32NextW(snap, ctypes.byref(entry))
k32.CloseHandle(snap)
if not pid:
    sys.exit("process not found")
h = k32.OpenProcess(0x0410, False, pid)
if not h:
    sys.exit("OpenProcess failed, error %d (run elevated)" % ctypes.get_last_error())

mods = []
arr = (wintypes.HMODULE * 4096)()
needed = wintypes.DWORD(0)
k32.K32EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(needed), 0x03)
for i in range(needed.value // ctypes.sizeof(wintypes.HMODULE)):
    mi, path = MODULEINFO(), ctypes.create_unicode_buffer(1024)
    if k32.K32GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)):
        k32.K32GetModuleFileNameExW(h, arr[i], path, 1024)
        mods.append((mi.lpBaseOfDll, mi.SizeOfImage, os.path.basename(path.value)))
mods.sort()
bases = [m[0] for m in mods]
i = bisect.bisect_right(bases, addr) - 1
owner = "%s+0x%x (size 0x%x)" % (mods[i][2], addr - mods[i][0], mods[i][1]) if i >= 0 and addr < mods[i][0] + mods[i][1] else "no module"

mbi = MEMORY_BASIC_INFORMATION()
if not k32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
    sys.exit("VirtualQueryEx failed, error %d" % ctypes.get_last_error())
print("pid %d address 0x%x: %s" % (pid, addr, owner))
print("region base 0x%x size 0x%x state %x protect %s type %s allocation base 0x%x" % (
    mbi.BaseAddress or 0, mbi.RegionSize, mbi.State, PROT.get(mbi.Protect & 0xFF, hex(mbi.Protect)),
    TYPE.get(mbi.Type, hex(mbi.Type)), mbi.AllocationBase or 0))

buf = ctypes.create_string_buffer(length)
got = ctypes.c_size_t(0)
k32.ReadProcessMemory(h, addr, buf, length, ctypes.byref(got))
data = buf.raw[:got.value]
for i in range(0, len(data), 16):
    print("  %012x  %s  %s" % (addr + i, data[i:i + 16].hex(" "), "".join(chr(c) if 32 <= c < 127 else "." for c in data[i:i + 16])))
if mbi.Protect & 0xFF in (0x10, 0x20, 0x40, 0x80):
    for ins in list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(data, addr))[:16]:
        print("  %012x  %-22s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
