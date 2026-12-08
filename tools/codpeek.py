"""Show one spot of a loaded module as it is in the file and in memory, with disassembly.

usage: codpeek.py <proc.exe> <module.dll> <hex rva> [length] [show_before]

Read-only for the target; run elevated when the target is elevated.
"""
import ctypes
import os
import site
import struct
import sys
from ctypes import wintypes

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wintypes.DWORD), ("EntryPoint", ctypes.c_void_p)]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]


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
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

proc, want, rva = sys.argv[1].lower(), sys.argv[2].lower(), int(sys.argv[3], 16)
length = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x40
before = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x10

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

arr = (wintypes.HMODULE * 4096)()
needed = wintypes.DWORD(0)
found = None
k32.K32EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(needed), 0x03)
for i in range(needed.value // ctypes.sizeof(wintypes.HMODULE)):
    mi, path = MODULEINFO(), ctypes.create_unicode_buffer(1024)
    if k32.K32GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)):
        k32.K32GetModuleFileNameExW(h, arr[i], path, 1024)
        if os.path.basename(path.value).lower() == want:
            found = (mi.lpBaseOfDll, mi.SizeOfImage, path.value)
if not found:
    sys.exit("module not found")
base, size, path = found
pe = pefile.PE(path, fast_load=True)
sec = [s for s in pe.sections if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)]
print("%s base=0x%x size=0x%x section=%s" % (path, base, size, sec[0].Name.rstrip(b"\0").decode("latin1") if sec else "?"))

lo, hi = max(rva - before, 0), rva + length
on_disk = open(path, "rb").read()[pe.get_offset_from_rva(lo):pe.get_offset_from_rva(hi)]
buf = ctypes.create_string_buffer(hi - lo)
got = ctypes.c_size_t(0)
if not k32.ReadProcessMemory(h, base + lo, buf, hi - lo, ctypes.byref(got)):
    sys.exit("ReadProcessMemory failed, error %d" % ctypes.get_last_error())
in_mem = buf.raw

md = Cs(CS_ARCH_X86, CS_MODE_64)
for title, data in (("file", on_disk), ("memory", in_mem)):
    print("\n%s:" % title)
    for i in range(0, len(data), 16):
        print("  %08x  %s" % (lo + i, data[i:i + 16].hex(" ")))
# disassembly from the requested spot (an instruction boundary there is what the caller guarantees)
chunk = in_mem[before:]
for ins in list(md.disasm(chunk, base + rva))[:12]:
    print("  mem %08x  %-24s %s %s" % (ins.address - base, ins.bytes.hex(), ins.mnemonic, ins.op_str))
chunk = on_disk[before:]
for ins in list(md.disasm(chunk, base + rva))[:12]:
    print("  file %08x  %-24s %s %s" % (ins.address - base, ins.bytes.hex(), ins.mnemonic, ins.op_str))
