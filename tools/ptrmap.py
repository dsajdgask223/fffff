"""Map absolute pointers stored in a memory dump to the modules that were loaded
in the process, and resolve them to export names where the module file is readable.

usage: ptrmap.py <rebuilt.dll> <modules.txt> <out.txt> <hex scan_from_rva>

Prints: pointer counts per module, runs of consecutive pointers (IAT-like), and
for every executable stub section the jmp/mov thunks with their targets.
Read-only: the module files are only parsed for their export tables.
"""
import bisect
import os
import re
import site
import struct
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

dump_path, modules_path, out_path, scan_from = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4], 16)
per_run = int(sys.argv[5]) if len(sys.argv) > 5 else 80
data = open(dump_path, "rb").read()
image_base, = struct.unpack_from("<Q", data, struct.unpack_from("<I", data, 0x3C)[0] + 24 + 24)
out = open(out_path, "w", encoding="utf-8", newline="\n")

mods = []
for line in open(modules_path, encoding="utf-8"):
    m = re.match(r"(0x[0-9a-f]+)\s+size=(0x[0-9a-f]+)\s+(\S+)\s+(.*)", line.strip())
    if m:
        mods.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4)))
mods.sort()
bases = [m[0] for m in mods]
exports = {}   # module index -> (sorted rvas, {rva: name})


def exports_of(i):
    if i not in exports:
        base, size, name, path = mods[i]
        table, names = [], {}
        try:
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            for sym in getattr(pe, "DIRECTORY_ENTRY_EXPORT", ()).symbols:
                if sym.name is not None:
                    names.setdefault(sym.address, sym.name.decode("latin1"))
            table = sorted(names)
        except (OSError, pefile.PEFormatError) as e:
            table, names = [], {"!": "!unreadable: %s" % e}
        exports[i] = (table, names)
    return exports[i]


def describe(addr):
    i = bisect.bisect_right(bases, addr) - 1
    if i < 0 or addr >= mods[i][0] + mods[i][1]:
        return None
    base, size, name, path = mods[i]
    rva = addr - base
    table, names = exports_of(i)
    if rva in names:
        return "%s!%s" % (name, names[rva])
    j = bisect.bisect_right(table, rva) - 1
    if j >= 0:
        return "%s+0x%x (near %s+0x%x)" % (name, rva, names[table[j]], rva - table[j])
    return "%s+0x%x" % (name, rva)


pe = pefile.PE(data=data, fast_load=True)
pe_base = pe.OPTIONAL_HEADER.ImageBase
code = [s for s in pe.sections if s.Characteristics & 0x20000000 and s.VirtualAddress == 0x1000]

# 1. pointers in every section after the code section
counts, hits = {}, []
for s in pe.sections:
    start = max(s.VirtualAddress, scan_from)
    end = s.VirtualAddress + s.Misc_VirtualSize
    if start >= end:
        continue
    for off in range((start + 7) & ~7, end - 7, 8):
        v, = struct.unpack_from("<Q", data, off)
        if pe_base <= v < pe_base + len(data) or 0x7FF000000000 <= v < 0x800000000000:
            d = describe(v)
            if d:
                mod = d.split("!")[0].split("+")[0]
                counts[mod] = counts.get(mod, 0) + 1
                hits.append((off, v, d))
out.write("image base 0x%x, modules %d, pointers into modules: %d\n" % (pe_base, len(mods), len(hits)))
for mod, n in sorted(counts.items(), key=lambda kv: -kv[1]):
    out.write("  %6d  %s\n" % (n, mod))

# 2. runs of consecutive pointers (IAT-like)
out.write("\nIAT-like runs (>= 6 consecutive module pointers):\n")
run = []
for off, v, d in hits + [(None, None, None)]:
    if off is not None and run and off == run[-1][0] + 8:
        run.append((off, v, d))
        continue
    if len(run) >= 6:
        out.write("run at rva 0x%x, %d entries\n" % (run[0][0], len(run)))
        for off, v, d in run[:per_run]:
            out.write("    %08x -> %s\n" % (off, d))
        if len(run) > per_run:
            out.write("    ... %d more\n" % (len(run) - per_run))
    run = [(off, v, d)] if off is not None else []

# 3. thunks in the small executable sections
out.write("\nexecutable stub sections:\n")
for s in pe.sections:
    if not s.Characteristics & 0x20000000 or s.VirtualAddress == 0x1000:
        continue
    out.write("section %s rva=0x%x size=0x%x\n" % (s.Name.rstrip(b"\0").decode("latin1"), s.VirtualAddress, s.Misc_VirtualSize))
    pos, end = s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize
    shown = 0
    while pos < end - 6 and shown < 64:
        b0, b1 = data[pos], data[pos + 1]
        if b0 == 0xFF and b1 == 0x25:          # jmp [rip+disp32]
            disp, = struct.unpack_from("<i", data, pos + 2)
            slot = pos + 6 + disp
            val, = struct.unpack_from("<Q", data, slot) if 0 <= slot <= len(data) - 8 else (0,)
            out.write("  %08x jmp [0x%x] -> %s\n" % (pos, slot, describe(val) or hex(val)))
            pos, shown = pos + 6, shown + 1
        elif b0 == 0x48 and b1 == 0x8B and data[pos + 2] == 0x05:   # mov rax,[rip+disp32]
            disp, = struct.unpack_from("<i", data, pos + 3)
            slot = pos + 7 + disp
            val, = struct.unpack_from("<Q", data, slot) if 0 <= slot <= len(data) - 8 else (0,)
            out.write("  %08x mov rax,[0x%x] -> %s ; then %s\n" % (
                pos, slot, describe(val) or hex(val), data[pos + 7:pos + 12].hex()))
            pos, shown = pos + 12, shown + 1
        elif b0 == 0x48 and b1 == 0xB8:        # mov rax, imm64 ; jmp rax
            val, = struct.unpack_from("<Q", data, pos + 2)
            out.write("  %08x mov rax,0x%x -> %s ; then %s\n" % (pos, val, describe(val) or hex(val), data[pos + 10:pos + 14].hex()))
            pos, shown = pos + 14, shown + 1
        elif b0 == 0xE9:
            disp, = struct.unpack_from("<i", data, pos + 1)
            out.write("  %08x jmp 0x%x\n" % (pos, pos + 5 + disp))
            pos, shown = pos + 5, shown + 1
        elif b0 == 0x00:
            pos += 1
        else:
            pos += 1
out.close()
print("wrote", out_path)
