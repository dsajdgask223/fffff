"""Temporary: exception record captured by a machine-code vectored handler (fixture debugging)."""
import subprocess
import sys

WRAP = r'''
import ctypes, os, struct, sys, time
from ctypes import wintypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.CreateThread.restype = wintypes.HANDLE
k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.AddVectoredExceptionHandler.restype = ctypes.c_void_p
k32.AddVectoredExceptionHandler.argtypes = [wintypes.ULONG, ctypes.c_void_p]
k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

code = k32.VirtualAlloc(None, 0x10000, 0x3000, 0x40)
store = ctypes.c_uint64.from_address(code + 0x80)
counter = ctypes.c_uint64.from_address(code + 0x88)
# vectored handler: *store = ExceptionPointers; return EXCEPTION_CONTINUE_EXECUTION
handler = code + 0x400
ctypes.memmove(handler, bytes.fromhex("488bc1") + b"\x48\xb9" + struct.pack("<Q", code + 0x80) + bytes.fromhex("488901") + bytes.fromhex("48c7c0ffffffffc3"), 24)
k32.AddVectoredExceptionHandler(1, handler)


def mark():
    return b"\x48\xb8" + struct.pack("<Q", code + 0x88) + bytes.fromhex("48ff00")


sleep = b"\x48\xb8" + struct.pack("<Q", ctypes.cast(k32.Sleep, ctypes.c_void_p).value) + b"\xff\xd0"
bodies = {
    "sleep": bytes.fromhex("4883ec28") + mark() + bytes.fromhex("48b901000000") + sleep + mark() + bytes.fromhex("4883c428c3"),
    "selfav": bytes.fromhex("4883ec28") + mark() + bytes.fromhex("48b80000000000000000488b00") + bytes.fromhex("4883c428c3"),   # read [0]
}
what = sys.argv[1]
body = bodies["sleep" if what == "main" else what]
ctypes.memmove(code, body, len(body))
print("main tid %d, code 0x%x" % (k32.GetCurrentThreadId(), code), flush=True)
tid = wintypes.DWORD()
if what == "main":
    ctypes.CFUNCTYPE(None)(code)()
else:
    k32.CreateThread(None, 0, code, None, 0, ctypes.byref(tid))
k32.WaitForSingleObject(None, 1) if False else time.sleep(0.4)
print("counter %d, store 0x%x" % (counter.value, store.value), flush=True)
if store.value:
    p = store.value
    rec = ctypes.string_at(ctypes.c_uint64.from_address(p).value, 0x30)
    ctxp = ctypes.c_uint64.from_address(p + 8).value
    code_, flags, _, address, nparams = struct.unpack_from("<IIQQI", rec, 0)
    params = struct.unpack_from("<QQ", rec, 0x20)
    rsp = ctypes.c_uint64.from_address(ctxp + 0x98).value
    rip = ctypes.c_uint64.from_address(ctxp + 0xF8).value
    rax = ctypes.c_uint64.from_address(ctxp + 0x78).value
    print("exception 0x%x flags 0x%x at 0x%x params %s | rip 0x%x rsp 0x%x rax 0x%x" % (
        code_, flags, address, [hex(x) for x in params[:nparams]], rip, rsp, rax), flush=True)
    bytes_at = ctypes.string_at(rip, 12) if rip else b""
    print("bytes at rip: %s" % bytes_at.hex(" "), flush=True)
os._exit(0)
'''
for what in sys.argv[1:]:
    r = subprocess.run([sys.executable, "-I", "-c", WRAP, what], capture_output=True, text=True, timeout=20)
    print("== %-7s process exit 0x%08x" % (what, r.returncode & 0xFFFFFFFF))
    print(r.stdout.rstrip())
    if r.stderr.strip():
        print("stderr:", r.stderr.strip()[-600:])
