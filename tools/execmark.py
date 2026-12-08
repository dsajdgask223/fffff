"""Test helper for memloop.py: allocate an executable private region with a known
marker and keep the process alive, so the scanner has something to find.

usage: execmark.py <seconds>
"""
import ctypes
import sys
import time

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.VirtualAlloc.restype = ctypes.c_void_p
k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
base = k.VirtualAlloc(None, 4 << 20, 0x3000, 0x40)          # RWX
block = b"\x48\x83\xec\x28\x48\x8d\x0d" + b"MEMLOOP-EXEC-MARK" + b"\x90" * 0x700
for i in range(8):
    ctypes.memmove(base + 0x1000 + i * 0x800, block, len(block))
print("marked region at 0x%x" % base, flush=True)
time.sleep(float(sys.argv[1]))
