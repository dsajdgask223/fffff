"""Dump DPAPI-protected blobs (current user) as hex + printable text."""
import ctypes
import ctypes.wintypes as wt
import sys


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def unprotect(raw):
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    inp = DATA_BLOB(len(raw), ctypes.cast(ctypes.create_string_buffer(raw), ctypes.POINTER(ctypes.c_char)))
    out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(inp), None, None, None, None, 0, ctypes.byref(out)):
        raise OSError(ctypes.GetLastError())
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


for path in sys.argv[1:]:
    raw = open(path, "rb").read()
    print(f"\n=== {path} ({len(raw)} bytes)")
    try:
        dec = unprotect(raw)
    except OSError as e:
        print("  unprotect failed:", e)
        continue
    print(f"  decrypted {len(dec)} bytes")
    print("  hex:", dec.hex())
    print("  repr:", repr(dec[:2000]))
