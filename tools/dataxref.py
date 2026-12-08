"""Find every instruction that references given data addresses (rip-relative), with function names.

usage: dataxref.py <pe> <funcs.tsv> <out.txt> <hex va> [<hex va> ...]
"""
import bisect
import site
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import capstone
import pefile

pe_path, funcs_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
targets = {int(a, 16) for a in sys.argv[4:]}
data = open(pe_path, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sect = [(base + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

funcs = []
for line in open(funcs_path, encoding="utf-8"):
    if line.startswith("#"):
        continue
    va, rva, name = line.rstrip("\n").split("\t")
    funcs.append((int(va, 16), name))
funcs.sort()
starts = [f[0] for f in funcs]


def va_to_off(va):
    for sva, raw, size in sect:
        if sva <= va < sva + size:
            return raw + (va - sva)
    return None


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
hits = []
text_start, text_end = sect[0][0], sect[0][0] + sect[0][2]
for i, (start, name) in enumerate(funcs):
    if not (text_start <= start < text_end):
        continue
    end = funcs[i + 1][0] if i + 1 < len(funcs) else start + 0x200
    off = va_to_off(start)
    for ins in md.disasm(data[off:off + (end - start)], start):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                if t in targets:
                    hits.append((t, ins.address, name, ins.mnemonic, ins.op_str))
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    for t in sorted(targets):
        f.write(f"=== 0x{t:x}\n")
        for tt, addr, name, mn, ops in hits:
            if tt == t:
                f.write(f"  0x{addr:x}  {mn} {ops}   in {name}\n")
print(f"{len(hits)} hits -> {out_path}")
