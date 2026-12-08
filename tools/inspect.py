"""Quick file triage: magic, PE summary, entropy, head hexdump."""
import hashlib
import os
import sys

import pefile


def entropy(b):
    from collections import Counter
    import math
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def triage(path):
    d = open(path, "rb").read()
    print(f"\n=== {path}")
    print(f"size={len(d)} sha256={hashlib.sha256(d).hexdigest()}")
    print("head:", d[:32].hex())
    print("ascii:", "".join(chr(c) if 32 <= c < 127 else "." for c in d[:64]))
    if d[:2] == b"MZ":
        try:
            pe = pefile.PE(data=d, fast_load=True)
            print("PE machine=%04x ts=%08x ep=%x base=%x subsys=%d dllchars=%04x"
                  % (pe.FILE_HEADER.Machine, pe.FILE_HEADER.TimeDateStamp,
                     pe.OPTIONAL_HEADER.AddressOfEntryPoint, pe.OPTIONAL_HEADER.ImageBase,
                     pe.OPTIONAL_HEADER.Subsystem, pe.OPTIONAL_HEADER.DllCharacteristics))
            for s in pe.sections:
                name = s.Name.rstrip(b"\0").decode(errors="replace")
                print("  %-8s va=%08x vs=%08x raw=%08x off=%08x ent=%.3f"
                      % (name, s.VirtualAddress, s.Misc_VirtualSize,
                         s.SizeOfRawData, s.PointerToRawData, s.get_entropy()))
            ov = pe.get_overlay_data_start_offset()
            if ov is not None and ov < len(d):
                print(f"  overlay off={ov:x} size={len(d)-ov}")
        except Exception as e:
            print("  PE parse failed:", e)
    elif d[:4] == b"PK\x03\x04":
        import zipfile
        try:
            z = zipfile.ZipFile(path)
            names = z.namelist()
            print(f"  zip entries={len(names)}")
            for n in names[:20]:
                print("   ", n)
        except Exception as e:
            print("  zip error", e)
    else:
        print("  entropy=%.3f" % entropy(d[:1 << 20]))


if __name__ == "__main__":
    for p in sys.argv[1:]:
        triage(p)
