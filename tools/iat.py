"""Print IAT slot addresses for import names matching a regex.

usage: iat.py <pe> <regex>
"""
import re
import site
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

data = open(sys.argv[1], "rb").read()
pe = pefile.PE(data=data)
pat = re.compile(sys.argv[2], re.I)
for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dll = entry.dll.decode()
    for imp in entry.imports:
        name = (imp.name or b"").decode()
        if pat.search(name):
            print(f"0x{imp.address:x}  {dll}!{name}")
