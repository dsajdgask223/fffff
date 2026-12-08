"""Decode every obfuscated string literal in the client.

The client decodes literals with QDQM40Cz8(key uint64, blob []byte):
    seed = LE32(blob[:4]); state = (seed*G + G) ^ key
    for each byte: state += G; out = b ^ (splitmix64_finalize(state) & 0xff)
Blob slice headers are globals loaded right before the call.

usage: deobf.py <pe> <funcs.tsv> <out.txt> [decoder va hex]
"""
import bisect
import re
import site
import struct
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import capstone
import pefile

pe_path, funcs_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
decoder_va = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x140517320
G = 0x9E3779B97F4A7C15
MASK = (1 << 64) - 1

data = open(pe_path, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sect = [(base + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]


def va_to_off(va):
    for sva, raw, size in sect:
        if sva <= va < sva + size:
            return raw + (va - sva)
    return None


funcs = []
for line in open(funcs_path, encoding="utf-8"):
    if line.startswith("#"):
        continue
    va, rva, name = line.rstrip("\n").split("\t")
    funcs.append((int(va, 16), name))
funcs.sort()
starts = [f[0] for f in funcs]


def decode(key, blob):
    seed = struct.unpack_from("<I", blob)[0]
    state = ((seed * G + G) & MASK) ^ key
    out = bytearray()
    for b in blob[4:]:
        state = (state + G) & MASK
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
        z ^= z >> 31
        out.append(b ^ (z & 0xFF))
    return bytes(out)


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
text_start, text_end = sect[0][0], sect[0][0] + sect[0][2]
rows = []
for i, (start, name) in enumerate(funcs):
    if not (text_start <= start < text_end):
        continue
    end = funcs[i + 1][0] if i + 1 < len(funcs) else start + 0x200
    off = va_to_off(start)
    ins_list = list(md.disasm(data[off:off + (end - start)], start))
    for idx, ins in enumerate(ins_list):
        if ins.mnemonic != "call" or not ins.op_str.startswith("0x") or int(ins.op_str, 16) != decoder_va:
            continue
        key = None
        sl = {}
        for prev in ins_list[max(0, idx - 14):idx][::-1]:
            if key is None and prev.mnemonic == "movabs" and prev.op_str.startswith("rax, 0x"):
                key = int(prev.op_str.split(", ")[1], 16)
            m = re.match(r"(rbx|rcx|rdi), qword ptr \[rip \+ (0x[0-9a-f]+)\]", prev.op_str)
            if m and m.group(1) not in sl:
                sl[m.group(1)] = prev.address + prev.size + int(m.group(2), 16)
        if key is None or len(sl) < 2:
            continue
        ptr_va = sl.get("rbx")
        len_va = sl.get("rcx")
        cap_va = sl.get("rdi")
        o = va_to_off(ptr_va) if ptr_va is not None else None
        note = ""
        text = None
        if o is None:
            note = "header not in file / pattern not resolved"
        else:
            p, ln = struct.unpack_from("<QQ", data, o)
            ln = min(ln, struct.unpack_from("<Q", data, o + 16)[0]) if cap_va else ln
            bo = va_to_off(p)
            if bo is None or ln < 4 or ln > 4096:
                note = f"runtime-set header (ptr=0x{p:x} len={ln})"
            else:
                text = decode(key, data[bo:bo + ln])
        rows.append((ins.address, name, key, text, note))

with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    for addr, name, key, text, note in rows:
        if text is None:
            f.write(f"0x{addr:x}  key=0x{key:016x}  <{note}>  in {name}\n")
        else:
            s = text.decode("utf-8", "replace")
            f.write(f"0x{addr:x}  key=0x{key:016x}  {s!r}  in {name}\n")
print(f"{len(rows)} decoded literals -> {out_path}")
