"""Decrypt the DPAPI fields inside config.json and report structure."""
import ctypes
import ctypes.wintypes as wt
import json
import sys


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def unprotect(raw):
    inp = DATA_BLOB(len(raw), ctypes.cast(ctypes.create_string_buffer(raw), ctypes.POINTER(ctypes.c_char)))
    out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(inp), None, None, None, None, 0, ctypes.byref(out)):
        raise OSError(ctypes.GetLastError())
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


for path in sys.argv[1:]:
    cfg = json.load(open(path, encoding="utf-8"))
    print(f"\n=== {path}")
    for k, v in cfg.items():
        if isinstance(v, dict) and "data" in v and isinstance(v["data"], str):
            raw = bytes.fromhex(v["data"])
            print(f"  [{k}] blob={len(raw)} version={v.get('version')}")
            try:
                dec = unprotect(raw)
            except OSError as e:
                print("   unprotect failed:", e)
                continue
            print(f"   plain={len(dec)} hex={dec.hex()}")
            print("   repr=", repr(dec[:1500]))
