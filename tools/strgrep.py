"""Regex search over ASCII runs in a binary, with context windows.

usage: strgrep.py <path> <out.txt> <min_run_len> <before> <after> <regex> [<regex> ...]
"""
import re
import site
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

path, out_path, min_len, before, after = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
pats = [re.compile(p.encode(), re.I) for p in sys.argv[6:]]

data = open(path, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
sects = [(s.Name.rstrip(b"\0").decode(), s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]


def sect_of(off):
    for name, raw, size in sects:
        if raw <= off < raw + size:
            return name
    return "?"


run_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
seen = set()
n = 0
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    for m in run_re.finditer(data):
        run = m.group()
        for pat in pats:
            for hit in pat.finditer(run):
                s = max(0, hit.start() - before)
                e = min(len(run), hit.end() + after)
                ctx = run[s:e].decode("ascii")
                key = ctx[:200]
                if key in seen:
                    continue
                seen.add(key)
                off = m.start() + hit.start()
                f.write(f"0x{off:08x} [{sect_of(off)}] {ctx}\n")
                n += 1
print(f"{n} hits -> {out_path}")
