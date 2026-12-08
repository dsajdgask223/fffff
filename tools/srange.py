"""Print the strings (from dstrings.py output) whose RVA lies in a range.

usage: srange.py <strings.txt> <hex_from> <hex_to>
"""
import sys

lo, hi = int(sys.argv[2], 16), int(sys.argv[3], 16)
for line in open(sys.argv[1], encoding="utf-8"):
    rva = int(line[2:10], 16)
    if lo <= rva < hi:
        print(line.rstrip()[:240])
