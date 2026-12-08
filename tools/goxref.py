"""Find code sites that reference string literals (rip-relative LEA) and name the function.

usage: goxref.py <pe> <funcs.tsv> <out.txt> <literal> [<literal> ...]
"""
import bisect
import re
import site
import struct
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

pe_path, funcs_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
literals = sys.argv[4:]
data = open(pe_path, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sect = [(s.Name.rstrip(b"\0").decode(), base + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
text = sect[0]
text_va, text_raw, text_size = text[1], text[2], text[3]


def off_to_va(off):
    for name, va, raw, size in sect:
        if raw <= off < raw + size:
            return va + (off - raw)
    return None


def va_to_off(va):
    for name, sva, raw, size in sect:
        if sva <= va < sva + size:
            return raw + (va - sva)
    return None


funcs = []
for line in open(funcs_path, encoding="utf-8"):
    if line.startswith("#"):
        continue
    va, rva, name = line.rstrip("\n").split("\t")
    funcs.append((int(va, 16), int(rva, 16), name))
funcs.sort()
starts = [f[0] for f in funcs]


def func_of(va):
    i = bisect.bisect_right(starts, va) - 1
    if i < 0:
        return None
    return funcs[i]


# targets: every occurrence of every literal, mapped to its VA
want = {}
for lit in literals:
    b = lit.encode("utf-8")
    pos = 0
    while True:
        pos = data.find(b, pos)
        if pos < 0:
            break
        va = off_to_va(pos)
        if va is not None:
            want.setdefault(va, lit)
        pos += 1

# rip-relative LEA: REX.W (+optional R/B) 8D /r with mod=00 rm=101
lea = re.compile(rb"[\x48\x49\x4c\x4d]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
sites = []
for m in lea.finditer(data, text_raw, text_raw + text_size):
    disp = struct.unpack_from("<i", data, m.end())[0]
    va = off_to_va(m.end() + 4)
    if va is None:
        continue
    target = va + disp
    if target in want:
        sites.append((want[target], va, m.group()[0], m.group()[2]))
sites.sort(key=lambda t: (t[1], t[0]))

with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    for lit, va, rex, modrm in sites:
        fn = func_of(va)
        name = f"{fn[2]} @0x{fn[0]:x}" if fn else "?"
        idx = (modrm >> 3) & 7
        reg = f"r{8 + idx}" if rex in (0x4C, 0x4D) else ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"][idx]
        f.write(f"0x{va:x}  lea {reg:4s} -> {lit!r:50s}  in {name}\n")
print(f"{len(sites)} xrefs for {len(literals)} literals -> {out_path}")
