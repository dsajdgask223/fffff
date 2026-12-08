"""Diagnose pclntab location: scan for textStart value and dump candidate headers.

usage: diag_pcln.py <pe path>
"""
import site
import struct
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
data = open(sys.argv[1], "rb").read()
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text_rva = pe.sections[0].VirtualAddress
print(f"imagebase=0x{base:x} text_rva=0x{text_rva:x}")


def u(fmt, off):
    return struct.unpack_from(fmt, data, off)[0]


# 1) header found by textStart field (offset +24 in Go 1.18+ header)
needle = struct.pack("<Q", base + text_rva)
pos = 0
hits = 0
while True:
    pos = data.find(needle, pos)
    if pos < 0:
        break
    hdr = pos - 24
    if hdr >= 0:
        nfunc, nfiles = u("<Q", hdr + 8), u("<Q", hdr + 16)
        offs = [u("<Q", hdr + 32 + 8 * i) for i in range(5)]
        print(f"textStart hit @0x{pos:x} -> hdr=0x{hdr:x} magic=0x{u('<I', hdr):08x} bytes[4:8]={data[hdr+4:hdr+8].hex()} "
              f"nfunc={nfunc} nfiles={nfiles} offs={[hex(x) for x in offs]}")
    pos += 1
    hits += 1
print(f"textStart hits: {hits}")

# 2) dump the pad/minLC/ptrSize candidates
pos = 0
n = 0
while True:
    pos = data.find(b"\x00\x00\x01\x08", pos)
    if pos < 0:
        break
    hdr = pos - 4
    if hdr >= 0 and n < 70:
        vals = [u("<Q", hdr + 8 + 8 * i) for i in range(7)]
        print(f"cand hdr=0x{hdr:x} magic=0x{u('<I', hdr):08x} fields={[hex(v) for v in vals]}")
        n += 1
    pos += 1

# 3) where do symbol-name strings live? sample known names
for s in (b"net/http/internal/httpcommon.CachedCanonicalHeader", b"GetBuildHash", b"runtime.text", b"runtime.main"):
    p = data.find(s)
    print(f"{s.decode():48s} first @0x{p:x}" if p >= 0 else f"{s.decode():48s} not found")
