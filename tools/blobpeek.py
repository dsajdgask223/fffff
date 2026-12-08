"""Inspect cache blobs: header bytes, embedded URLs, and whether a compressed
stream inside decompresses to readable text.

usage: blobpeek.py <dir> <out.txt>
"""
import os
import sys
import zlib

src, out_path = sys.argv[1], sys.argv[2]
out = open(out_path, "w", encoding="utf-8", newline="\n")


def preview(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def printable_ratio(b):
    return sum(1 for c in b if c in (9, 10, 13) or 32 <= c < 127) / max(1, len(b))


files = sorted(f for f in os.listdir(src) if f.lower().endswith(".blob"))
out.write("files: %d\n" % len(files))
for name in files:
    data = open(os.path.join(src, name), "rb").read()
    out.write("\n== %s size=%d\n" % (name, len(data)))
    out.write("  head: %s | %s\n" % (data[:48].hex(), preview(data[:48])))
    runs, start = [], 0
    while start < min(len(data), 0x400):
        i = start
        while i < len(data) and (32 <= data[i] < 127):
            i += 1
        if i - start >= 10:
            runs.append(data[start:i].decode("latin1"))
        start = max(i, start + 1)
    for r in runs[:6]:
        out.write("  ascii: %s\n" % r[:160])
    best = None
    for magic, wbits in ((b"\x1f\x8b\x08", 31), (b"\x78\x9c", 15), (b"\x78\xda", 15), (b"\x78\x01", 15)):
        pos = data.find(magic)
        while pos != -1 and pos < 0x400:
            for wb in (wbits, -15 if wbits == 15 else wbits):
                try:
                    d = zlib.decompressobj(wb)
                    plain = d.decompress(data[pos:], 1 << 20)
                except zlib.error:
                    continue
                if len(plain) > 256 and best is None or (best and len(plain) > best[0]):
                    best = (len(plain), pos, wb, plain)
            pos = data.find(magic, pos + 1)
    if best:
        n, pos, wb, plain = best
        out.write("  decompressed from 0x%x (wbits=%d): >= %d bytes, printable=%.2f\n" % (
            pos, wb, n, printable_ratio(plain[:4096])))
        out.write("  text: %s\n" % preview(plain[:300]))
    else:
        out.write("  no decompressible stream near the header; printable=%.2f\n" % printable_ratio(data[:4096]))
out.close()
print("wrote", out_path)
