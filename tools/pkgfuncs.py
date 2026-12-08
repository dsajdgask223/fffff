"""List functions of a package (by name prefix) with sizes.

usage: pkgfuncs.py <funcs.tsv> <prefix>
"""
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
rows = []
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith("#"):
        continue
    va, rva, name = line.rstrip("\n").split("\t")
    rows.append((int(va, 16), name))
rows.sort()
prefix = sys.argv[2]
for i, (va, name) in enumerate(rows):
    if not name.startswith(prefix):
        continue
    end = rows[i + 1][0] if i + 1 < len(rows) else va
    print(f"0x{va:x}  {end - va:6d}  {name[len(prefix):]}")
