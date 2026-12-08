"""Search a strings file produced by dstrings.py with case-insensitive regexes.

usage: sfind.py <strings.txt> <limit> <regex>...
"""
import re
import sys

lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
limit = int(sys.argv[2])
for arg in sys.argv[3:]:
    rx = re.compile(arg, re.I)
    hits = [l for l in lines if rx.search(l)]
    print("=== /%s/: %d hits" % (arg, len(hits)))
    for l in hits[:limit]:
        print("   " + l[:230])
