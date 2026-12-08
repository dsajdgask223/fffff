"""Print the header and section table of a PE file.

usage: pecheck.py <file>
"""
import site
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile

data = open(sys.argv[1], "rb").read()
pe = pefile.PE(data=data, fast_load=True)
fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
print("machine=0x%x sections=%d characteristics=0x%x imagebase=0x%x sizeofimage=0x%x entry=0x%x" % (
    fh.Machine, fh.NumberOfSections, fh.Characteristics, oh.ImageBase, oh.SizeOfImage, oh.AddressOfEntryPoint))
for s in pe.sections:
    print("  %-8s rva=0x%08x vsize=0x%08x raw=0x%08x@0x%08x flags=0x%08x" % (
        s.Name.rstrip(b"\0").decode("latin1"), s.VirtualAddress, s.Misc_VirtualSize,
        s.SizeOfRawData, s.PointerToRawData, s.Characteristics))
for i, d in enumerate(oh.DATA_DIRECTORY):
    if d.VirtualAddress or d.Size:
        print("  directory[%d] rva=0x%x size=0x%x" % (i, d.VirtualAddress, d.Size))
print("file size=%d" % len(data))
