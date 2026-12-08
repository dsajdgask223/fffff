"""Debug helper: run memdump.runtime_function_run on a raw image.

usage: runtest.py <raw.bin> <hex code_lo> <hex code_hi> [...more ranges]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory

import memdump

image = open(sys.argv[1], "rb").read()
args = [int(a, 16) for a in sys.argv[2:]]
ranges = list(zip(args[0::2], args[1::2]))
run, off = memdump.runtime_function_run(image, ranges)
print("longest run: %d entries at rva 0x%x" % (run, off))
