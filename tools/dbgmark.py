"""Temporary bisect for hookmark: which step crashes the fixture."""
import ctypes
import os
import struct
import sys
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.CreateThread.restype = wintypes.HANDLE
k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.CreateThreadpoolWork.restype = ctypes.c_void_p
k32.CreateThreadpoolWork.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
k32.SubmitThreadpoolWork.argtypes = [ctypes.c_void_p]

code = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
print("alloc 0x%x" % code, flush=True)
what = sys.argv[1]
if what == "thread":
    sleep = ctypes.cast(k32.Sleep, ctypes.c_void_p).value
    print("sleep 0x%x" % sleep, flush=True)
    ctypes.memmove(code, bytes.fromhex("4883ec2848b901000000") + b"\x48\xb8" + struct.pack("<Q", sleep)
                   + bytes.fromhex("ffd0ebed"), 23)
    tid = wintypes.DWORD()
    k32.CreateThread(None, 0, code, None, 0, ctypes.byref(tid))
    print("thread %d" % tid.value, flush=True)
elif what == "tp":
    TP_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)

    def work(instance, context):
        time.sleep(60)

    work_obj = k32.CreateThreadpoolWork(TP_CALLBACK(work), None, None)
    k32.SubmitThreadpoolWork(work_obj)
    print("submitted", flush=True)
elif what == "stubs":
    ctypes.memmove(code + 0x100, b"\xc3", 1)
    ctypes.memmove(code + 0x110, bytes.fromhex("b801000000c3"), 6)
    print("stubs", flush=True)
for i in range(10):
    time.sleep(0.3)
    print("alive %d" % i, flush=True)
os._exit(0)
