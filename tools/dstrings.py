"""Extract ASCII and UTF-16LE strings with their RVAs from a memory dump.

usage: dstrings.py <file> <out.txt> <min_len>

The file is treated as a flat image where file offset == RVA (true for the
rebuilt dump written by memdump.py).
"""
import re
import sys

data = open(sys.argv[1], "rb").read()
min_len = int(sys.argv[3])
out = open(sys.argv[2], "w", encoding="utf-8", newline="\n")
asc = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
u16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
n = 0
for m in asc.finditer(data):
    out.write("A %08x %s\n" % (m.start(), m.group().decode("ascii")))
    n += 1
for m in u16.finditer(data):
    out.write("W %08x %s\n" % (m.start(), m.group().decode("utf-16le")))
    n += 1
out.close()
print("wrote %d strings" % n)
