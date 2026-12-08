"""List distinct method names kept in a garbled Go binary, compactly.

usage: methods.py <funcs.tsv> [regex filter]
"""
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
flt = re.compile(sys.argv[2], re.I) if len(sys.argv) > 2 else None
garbled_pkg = re.compile(r"[A-Za-z0-9_]+")
method_of = re.compile(r"\)\.(\w+)(?:\[.*\])?$")
names = set()
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith("#"):
        continue
    name = line.rstrip("\n").split("\t")[2]
    pkg = name.split("(")[0].rsplit(".", 1)[0]
    # garble hashes package paths into mixed-case tokens without '/' or '.'
    if not (garbled_pkg.fullmatch(pkg) and re.search(r"[A-Z]", pkg)):
        continue
    m = method_of.search(name)
    if m and (not flt or flt.search(m.group(1))):
        names.add(m.group(1))
print(len(names))
print(", ".join(sorted(names)))
