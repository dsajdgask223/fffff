"""Find UTF-8 or raw byte strings in a file and print surrounding context.

usage: binfind.py <path> <out.txt> <radius> <needle>...
A needle starting with 'hex:' is raw hex, anything else is UTF-8 text.
"""
import sys

data = open(sys.argv[1], "rb").read()
out = open(sys.argv[2], "w", encoding="utf-8", newline="\n")
radius = int(sys.argv[3])
for arg in sys.argv[4:]:
    needle = bytes.fromhex(arg[4:]) if arg.startswith("hex:") else arg.encode("utf-8")
    start = 0
    n = 0
    while n < 40:
        i = data.find(needle, start)
        if i < 0:
            break
        lo = max(0, i - radius)
        hi = min(len(data), i + len(needle) + radius)
        ctx = data[lo:hi].decode("utf-8", "replace").replace("\r", "").replace("\n", "\\n")
        out.write(f"[{arg}] @0x{i:x}: {ctx}\n")
        start = i + len(needle)
        n += 1
    out.write(f"[{arg}] total {n}\n\n")
out.close()
print("ok")
