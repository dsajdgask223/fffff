"""Annotated disassembly of a Go function using the recovered function table.

usage: godis.py <pe> <funcs.tsv> <out.txt> [--brief] <func va | 0xADDR-within> [...]
--brief keeps only calls, string references and immediate loads.
Resolves call targets to function names and rip-relative LEA to string bytes.
"""
import bisect
import site
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import capstone
import pefile

args = sys.argv[1:]
brief = "--brief" in args
if brief:
    args.remove("--brief")
pe_path, funcs_path, out_path = args[0], args[1], args[2]
addrs = [int(a, 16) for a in args[3:]]
data = open(pe_path, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sect = [(s.Name.rstrip(b"\0").decode(), base + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize) for s in pe.sections]

funcs = []
for line in open(funcs_path, encoding="utf-8"):
    if line.startswith("#"):
        continue
    va, rva, name = line.rstrip("\n").split("\t")
    funcs.append((int(va, 16), name))
funcs.sort()
starts = [f[0] for f in funcs]
names = dict(funcs)


def va_to_off(va):
    for name, sva, raw, size, vs in sect:
        if sva <= va < sva + size:
            return raw + (va - sva)
    return None


def printable_at(va, n=70):
    off = va_to_off(va)
    if off is None:
        return None
    b = data[off:off + n]
    out = []
    for c in b:
        if 32 <= c < 127:
            out.append(chr(c))
        else:
            break
    return "".join(out)


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    for a in addrs:
        i = bisect.bisect_right(starts, a) - 1
        start = starts[i]
        end = starts[i + 1] if i + 1 < len(starts) else start + 0x400
        f.write(f"\n==== {funcs[i][1]}  0x{start:x}..0x{end:x} ({end - start} bytes)\n")
        off = va_to_off(start)
        code = data[off:off + (end - start)]
        for ins in md.disasm(code, start):
            note = ""
            if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
                t = int(ins.op_str, 16)
                if t in names:
                    note = f"  ; -> {names[t]}"
            # annotate rip-relative operands with the bytes they point to
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    tva = ins.address + ins.size + op.mem.disp
                    s = printable_at(tva)
                    tag = names.get(tva)
                    if s and len(s) >= 3:
                        note += f"  ; @0x{tva:x} {s!r}"
                    elif tag:
                        note += f"  ; {tag}"
                    elif not brief:
                        note += f"  ; @0x{tva:x}"
            if brief and not note and not (ins.mnemonic == "mov" and ins.op_str.split(",")[-1].strip().startswith(("0x", "-0x"))):
                continue
            f.write(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}{note}\n")
print(f"wrote {out_path}")
