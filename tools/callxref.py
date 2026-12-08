"""Find direct call/jmp sites targeting given function addresses.

usage: callxref.py <pe> <funcs.tsv> <out.txt> <hex va> [<hex va> ...]
"""
import bisect
import re
import site
import struct
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

pe_path, funcs_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
targets = {int(a, 16) for a in sys.argv[4:]}
data = open(pe_path, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
s0 = pe.sections[0]
text_va, text_raw, text_size = base + s0.VirtualAddress, s0.PointerToRawData, s0.SizeOfRawData

funcs = []
for line in open(funcs_path, encoding="utf-8"):
    if line.startswith("#"):
        continue
    va, rva, name = line.rstrip("\n").split("\t")
    funcs.append((int(va, 16), name))
funcs.sort()
starts = [f[0] for f in funcs]

hits = []
for m in re.finditer(rb"[\xe8\xe9]", data[text_raw:text_raw + text_size]):
    off = text_raw + m.start()
    if off + 5 > text_raw + text_size:
        break
    rel = struct.unpack_from("<i", data, off + 1)[0]
    src_va = text_va + (off - text_raw)
    tgt = src_va + 5 + rel
    if tgt in targets:
        i = bisect.bisect_right(starts, src_va) - 1
        hits.append((tgt, src_va, funcs[i][1] if i >= 0 else "?", "call" if m.group() == b"\xe8" else "jmp"))
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    for t in sorted(targets):
        rows = [h for h in hits if h[0] == t]
        f.write(f"=== 0x{t:x}  ({len(rows)} refs)\n")
        for _, src, name, kind in rows:
            f.write(f"  {kind} @0x{src:x}  in {name}\n")
print(f"{len(hits)} hits -> {out_path}")
