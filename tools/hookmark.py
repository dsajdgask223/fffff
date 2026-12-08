"""Test fixture for hookscan.py: a process with code outside every module.

  * an RWX allocation holding a thread routine that loops calling Sleep
  * a threadpool work item whose callback is a ctypes closure (private memory)
  * a top-level window whose window procedure was replaced with machine code
  * two API functions patched with jumps into the allocation (Beep, MessageBeep)

usage: hookmark.py <seconds> <pidfile>   -- writes its pid into <pidfile>,
        exits by itself after <seconds>
"""
import ctypes
import os
import struct
import sys
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.CreateThread.restype = wintypes.HANDLE
k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.CreateThreadpoolWork.restype = ctypes.c_void_p
k32.CreateThreadpoolWork.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
k32.SubmitThreadpoolWork.argtypes = [ctypes.c_void_p]
k32.FlushInstructionCache.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t]
MSG = wintypes.MSG
user32.DefWindowProcW.restype = ctypes.c_ssize_t
user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
user32.CreateWindowExW.restype = wintypes.HWND
user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU,
                                   wintypes.HINSTANCE, ctypes.c_void_p]
user32.SetWindowLongPtrW.restype = ctypes.c_ssize_t
user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_ssize_t]
user32.PeekMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
user32.MsgWaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, wintypes.DWORD]

MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE = 0x1000, 0x2000, 0x40
code = (k32.VirtualAlloc(None, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) + 15) & ~15


def write(addr, data):
    """Copy bytes to an address, lifting the page protection for a moment when needed."""
    old, back = wintypes.DWORD(), wintypes.DWORD()
    k32.VirtualProtect(addr, len(data), PAGE_EXECUTE_READWRITE, ctypes.byref(old))
    ctypes.memmove(addr, data, len(data))
    k32.VirtualProtect(addr, len(data), old.value, ctypes.byref(back))
    k32.FlushInstructionCache(k32.GetCurrentProcess(), addr, len(data))


seconds = int(sys.argv[1]) if len(sys.argv) > 1 else 60
if len(sys.argv) > 2:
    open(sys.argv[2], "w").write(str(os.getpid()))
print("pid %d, private executable memory at 0x%x" % (os.getpid(), code), flush=True)

# 1. thread routine: loop { Sleep(1) } -- while inside Sleep the return address into
#    this private code sits live on the thread's stack
sleep = ctypes.cast(k32.Sleep, ctypes.c_void_p).value
routine = code
write(routine, bytes.fromhex("4883ec2848b901000000") + b"\x48\xb8" + struct.pack("<Q", sleep)
      + bytes.fromhex("ffd0ebed"))
tid = wintypes.DWORD()
k32.CreateThread(None, 0, routine, None, 0, ctypes.byref(tid))
print("thread %d started in private memory (routine 0x%x)" % (tid.value, routine), flush=True)

# 2. threadpool thread (starts in ntdll) running a ctypes closure that lives in private memory
TP_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)


def work(instance, context):
    time.sleep(seconds + 60)


work_obj = k32.CreateThreadpoolWork(TP_CALLBACK(work), None, None)
k32.SubmitThreadpoolWork(work_obj)
print("threadpool work item submitted", flush=True)

# 3. inline patches of two API functions: jmp rel32 into a private stub, and mov rax,imm64; jmp rax
stub_ret = code + 0x100                      # just returns
write(stub_ret, b"\xc3")
stub_true = code + 0x110                     # returns TRUE
write(stub_true, bytes.fromhex("b801000000c3"))
print("stubs written", flush=True)
beep = ctypes.cast(k32.Beep, ctypes.c_void_p).value
print("Beep at 0x%x" % beep, flush=True)
write(beep, b"\xe9" + struct.pack("<i", stub_true - beep - 5))
print("Beep patched (jmp rel32)", flush=True)
mb = ctypes.cast(user32.MessageBeep, ctypes.c_void_p).value
write(mb, b"\x48\xb8" + struct.pack("<Q", stub_ret) + b"\xff\xe0")
print("MessageBeep at 0x%x patched (mov rax, imm64; jmp rax)" % mb, flush=True)

# 4. a window whose procedure is machine code in the allocation: DefWindowProcW(hwnd, msg, wp, lp)
defproc = ctypes.cast(user32.DefWindowProcW, ctypes.c_void_p).value
wndproc = code + 0x200
write(wndproc, bytes.fromhex("4883ec28") + b"\x48\xb8" + struct.pack("<Q", defproc) + bytes.fromhex("ffd04883c428c3"))
hwnd = user32.CreateWindowExW(0, "STATIC", "hookmark", 0x00CF0000, 0, 0, 200, 100, None, None, None, None)
ctypes.set_last_error(0)
res = user32.SetWindowLongPtrW(hwnd, -4, wndproc)        # GWLP_WNDPROC
user32.ShowWindow(hwnd, 0)                               # hidden, still processes messages
print("window 0x%x created, window procedure replaced with 0x%x (previous %x, error %d)" % (
    hwnd, wndproc, res & 0xFFFFFFFFFFFFFFFF, ctypes.get_last_error()), flush=True)

msg = MSG()
deadline = time.time() + seconds
while time.time() < deadline:
    while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):   # PM_REMOVE
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    user32.MsgWaitForMultipleObjects(0, None, False, 200, 0x04FF)
print("done", flush=True)
os._exit(0)                                               # the threads above never end on their own
