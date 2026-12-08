"""Hex dump a byte range of a file.

usage: hexdump.py <path> <hex offset> <hex length> [<hex offset> <hex length> ...]
"""
import sys

path = sys.argv[1]
data = open(path, "rb").read()
args = sys.argv[2:]
for i in range(0, len(args), 2):
    off, n = int(args[i], 16), int(args[i + 1], 16)
    b = data[off:off + n]
    print(f"--- 0x{off:x} len=0x{n:x}")
    for j in range(0, len(b), 16):
        row = b[j:j + 16]
        print(f"{off + j:08x}  {' '.join(f'{x:02x}' for x in row):<47}  |"
              + ''.join(chr(c) if 32 <= c < 127 else '.' for c in row) + "|")
