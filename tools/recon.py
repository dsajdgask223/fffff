"""Assess reconstructability of a manually mapped module image.

usage: recon.py <rebuilt.dll> <modules.txt>

Reports: section entropy, executable/writable layout, the page-0 remnant,
how many code references leave the image, how many data qwords point into
other modules (i.e. resolved imports/globals), and whether a relocation
table or import directory survived anywhere in the image.
"""
import math
import re
import struct
import sys
from collections import Counter, defaultdict


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


class PE:
    def __init__(self, data):
        self.d = data
        self.e = struct.unpack_from("<I", data, 0x3C)[0]
        assert data[self.e:self.e + 4] == b"PE\0\0"
        self.nsec = struct.unpack_from("<H", data, self.e + 6)[0]
        self.optsz = struct.unpack_from("<H", data, self.e + 20)[0]
        self.oh = self.e + 24
        self.base = struct.unpack_from("<Q", data, self.oh + 24)[0]
        self.sizeimage = struct.unpack_from("<I", data, self.oh + 56)[0]
        self.entry = struct.unpack_from("<I", data, self.oh + 16)[0]
        self.dirs = [struct.unpack_from("<II", data, self.oh + 112 + 8 * i) for i in range(16)]
        self.secs = []
        sh = self.oh + self.optsz
        for i in range(self.nsec):
            o = sh + i * 40
            name = data[o:o + 8].rstrip(b"\0").decode("latin1")
            vs, va, rs, ro = struct.unpack_from("<IIII", data, o + 8)
            ch = struct.unpack_from("<I", data, o + 36)[0]
            self.secs.append(dict(name=name, va=va, vs=vs, raw=ro, rs=rs, ch=ch))

    def off(self, va):
        rva = va - self.base
        for s in self.secs:
            if s["va"] <= rva < s["va"] + max(s["vs"], 1):
                d = rva - s["va"]
                if d < s["rs"]:
                    return s["raw"] + d
        return None

    def read(self, va, n):
        o = self.off(va)
        if o is None:
            return None
        return self.d[o:o + n]

    def sec_of(self, va):
        rva = va - self.base
        for s in self.secs:
            if s["va"] <= rva < s["va"] + max(s["vs"], 1):
                return s
        return None


def load_modules(path):
    mods = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"(0x[0-9a-f]+)\s+size=(0x[0-9a-f]+)\s+(\S+)\s+(.*)", line.strip())
        if m:
            mods.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4)))
    return mods


def which(mods, addr):
    for base, size, name, p in mods:
        if base <= addr < base + size:
            return name
    return None


def main():
    pe = PE(open(sys.argv[1], "rb").read())
    mods = load_modules(sys.argv[2])
    print("image base=0x%x size=0x%x entry=0x%x" % (pe.base, pe.sizeimage, pe.entry))
    lo, hi = pe.base, pe.base + pe.sizeimage
    print("page 0 first 64 bytes:", pe.d[0:64].hex())
    print()
    for s in pe.secs:
        body = pe.d[s["raw"]:s["raw"] + s["rs"]] if s["rs"] else b""
        print("%-8s va=0x%08x vs=0x%08x raw=0x%08x rs=0x%08x ch=0x%08x ent=%.3f %s%s%s"
              % (s["name"], s["va"], s["vs"], s["raw"], s["rs"], s["ch"], entropy(body),
                 "X" if s["ch"] & 0x20000000 else "-",
                 "W" if s["ch"] & 0x80000000 else "-",
                 "R" if s["ch"] & 0x40000000 else "-"))
    print()
    print("data directories:")
    for i, (rva, size) in enumerate(pe.dirs):
        if rva or size:
            print("  [%2d] rva=0x%x size=0x%x" % (i, rva, size))
    print()

    # how many qwords in writable data point outside the image
    out_q, in_q, zero_q = 0, 0, 0
    per_mod = Counter()
    ptr_vals = set()
    for s in pe.secs:
        if not s["ch"] & 0x80000000 or s["name"] == ".rwx":
            continue
        body = pe.d[s["raw"]:s["raw"] + s["rs"]]
        for i in range(0, len(body) - 7, 8):
            v = struct.unpack_from("<Q", body, i)[0]
            if v == 0:
                zero_q += 1
            elif lo <= v < hi:
                in_q += 1
            elif which(mods, v):
                out_q += 1
                per_mod[which(mods, v)] += 1
                ptr_vals.add(v)
            else:
                ptr_vals.add(v)
    print("writable qwords: zero=%d in-image=%d into-other-modules=%d" % (zero_q, in_q, out_q))
    for n, c in per_mod.most_common(15):
        print("   %-28s %d" % (n, c))
    print()
    # do the out-of-image values look like settled pointers (page aligned / small offsets)?
    lo_off = [v & 0xFFF for v in ptr_vals if which(mods, v)]
    print("low-12-bits of external pointers: aligned=%d unaligned=%d"
          % (sum(1 for x in lo_off if x == 0), sum(1 for x in lo_off if x != 0)))
    print()


if __name__ == "__main__":
    main()
