"""Test helper for memdump.py: build one allocation that looks like a manually
mapped module (stub header page, code page, data with a fake function table,
per-region protections) and keep the process alive.

usage: dumpmark.py <seconds>
"""
import ctypes
import struct
import sys
import time

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.VirtualAlloc.restype = ctypes.c_void_p
k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
k.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

base = k.VirtualAlloc(None, 6 << 20, 0x3000, 0x40)
ctypes.memmove(base, bytes.fromhex("4d5a780001000000040000000000000000000000000000004000000000000000"), 0x20)
ctypes.memmove(base + 0x78, b"PE\0\0", 4)
ctypes.memmove(base + 0x1000, bytes.fromhex("4883ec28488d0df553e301488d156ea7") + b"\x90" * 0x7f0, 0x800)
ctypes.memmove(base + 0x2000, b"Octarine: Additional data\0Build Time: Dec  3 2026 22:05:30\0", 0x40)
table = b"".join(struct.pack("<III", 0x1000 + i * 0x40, 0x1030 + i * 0x40, 0x210000 + i * 8) for i in range(100))
ctypes.memmove(base + 0x200000, table, len(table))
old = ctypes.c_ulong()
k.VirtualProtect(base, 0x1000, 0x02, ctypes.byref(old))             # header page: R
k.VirtualProtect(base + 0x1000, 0x1ff000, 0x20, ctypes.byref(old))    # code: RX
print("fake module at 0x%x" % base, flush=True)
time.sleep(float(sys.argv[1]))
