"""Enumerate Go function names/addresses from a PE's pclntab and dump buildinfo.

garble randomizes the pclntab magic and rewrites the buildinfo version, so the
header is located by its remaining fields (pad, minLC, ptrSize) and validated
structurally rather than by magic.

usage: gofuncs.py <pe path> <out.tsv> <own_methods.txt>
"""
import re
import site
import struct
import sys

sys.path.append(site.getusersitepackages())  # -I drops user site; packages live there

import pefile


def u(fmt, data, off):
    return struct.unpack_from(fmt, data, off)[0]


def varint(data, off):
    n = s = 0
    while True:
        b = data[off]
        off += 1
        n |= (b & 0x7F) << s
        if b < 0x80:
            return n, off
        s += 7


def parse_header(data, hdr):
    """Return header fields if data[hdr:] looks like a Go 1.18+ pclntab header."""
    if hdr < 0 or data[hdr + 4] != 0 or data[hdr + 5] != 0 or data[hdr + 7] != 8:
        return None
    o = hdr + 8
    try:
        nfunc = u("<Q", data, o); o += 8
        nfiles = u("<Q", data, o); o += 8
        text_start = u("<Q", data, o); o += 8
        funcname_off = u("<Q", data, o); o += 8
        cu_off = u("<Q", data, o); o += 8
        filetab_off = u("<Q", data, o); o += 8
        pctab_off = u("<Q", data, o); o += 8
        pcln_off = u("<Q", data, o); o += 8
    except struct.error:
        return None
    if not (100 < nfunc < 300_000) or nfiles > 5_000_000:
        return None
    end = len(data) - hdr
    # funcnametab sits right behind the 64-byte header, so its offset may be tiny
    if not (0x30 <= funcname_off < end) or not all(0x1000 < x < end for x in (cu_off, filetab_off, pctab_off, pcln_off)):
        return None
    if not (funcname_off < cu_off < filetab_off < pctab_off < pcln_off):
        return None
    if pcln_off + nfunc * 8 + 8 > end:
        return None
    return dict(magic=u("<I", data, hdr), nfunc=nfunc, nfiles=nfiles, text_start=text_start,
                funcname_off=funcname_off, cu_off=cu_off, filetab_off=filetab_off,
                pctab_off=pctab_off, pcln_off=pcln_off)


def main():
    path, out_path, own_path = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    data = open(path, "rb").read()
    pe = pefile.PE(data=data, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    text_rva = pe.sections[0].VirtualAddress
    sects = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

    def rva_of(off):
        for name, va, raw, size in sects:
            if raw <= off < raw + size:
                return va + (off - raw), name
        return None, None

    # --- buildinfo ---
    bi = data.find(b"\xff Go buildinf:")
    if bi >= 0:
        flags = data[bi + 15]
        print(f"buildinf @0x{bi:x} flags=0x{flags:02x}")
        if flags & 0x2:
            p = bi + 32
            n, p = varint(data, p)
            ver = data[p:p + n].decode("utf-8", "replace")
            p += n
            n, p = varint(data, p)
            mod = data[p:p + n].decode("utf-8", "replace")
            print("go version:", ver)
            for line in mod.splitlines():
                print("  mod:", line[:300])
    else:
        vers = sorted(set(m.group(0).decode() for m in re.finditer(rb"go1\.\d{1,2}(?:\.\d{1,2})?(?:-[a-z0-9]+)?\b", data)))
        print("no buildinf magic; go version strings:", vers[:10])

    # --- pclntab ---
    cands = []
    pos = 0
    while True:
        pos = data.find(b"\x00\x00\x01\x08", pos)
        if pos < 0:
            break
        cands.append(pos - 4)
        pos += 1
    valid = []
    for hdr in cands:
        h = parse_header(data, hdr)
        if h:
            valid.append((hdr, h))
    print(f"pclntab header candidates: {len(cands)}, structurally valid: {len(valid)}")
    if not valid:
        print("pclntab not found")
        return
    # prefer the one whose textStart matches the image
    valid.sort(key=lambda t: 0 if t[1]["text_start"] == base + text_rva else 1)
    hdr, h = valid[0]
    # textStart can be stored as 0 (filled at load time); fall back to the image's text VA
    text_start = h["text_start"] or (base + text_rva)
    rva, sn = rva_of(hdr)
    print(f"pclntab @0x{hdr:x} magic=0x{h['magic']:08x} nfunc={h['nfunc']} nfiles={h['nfiles']} "
          f"textStart=0x{text_start:x} (image base 0x{base:x} + 0x{text_rva:x}) "
          f"funcnameOff=0x{h['funcname_off']:x} pclnOff=0x{h['pcln_off']:x} section={sn} rva=0x{rva:x}")

    rows = []
    ft = hdr + h["pcln_off"]
    for i in range(h["nfunc"]):
        entryoff, funcoff = struct.unpack_from("<II", data, ft + i * 8)
        fo = ft + funcoff
        name_off = u("<i", data, fo + 4)
        ns = hdr + h["funcname_off"] + name_off
        ne = data.index(b"\0", ns)
        name = data[ns:ne].decode("utf-8", "replace")
        rows.append((text_start + entryoff, name))
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# imagebase=0x{base:x} nfunc={h['nfunc']}\n# va\trva\tname\n")
        for entry, name in rows:
            f.write(f"0x{entry:x}\t0x{entry - base:x}\t{name}\n")
    print(f"  wrote {len(rows)} functions -> {out_path}")

    # garble leaves hashed package names (mixed case, no '/' or '.') but keeps method names.
    pkg_count = {}
    own_methods = set()
    for _, name in rows:
        pkg = name.split("(")[0].rsplit(".", 1)[0]
        pkg_count[pkg] = pkg_count.get(pkg, 0) + 1
        if ")." in name or ").(" in name:
            m = re.search(r"\)\.(\w+)$", name)
            if m:
                own_methods.add((pkg, m.group(1)))
    garbled = {k: v for k, v in pkg_count.items() if re.fullmatch(r"[A-Za-z0-9_]+", k) and re.search(r"[A-Z]", k)}
    third = {k: v for k, v in pkg_count.items() if "/" in k or "." in k}
    print(f"  garbled (own) packages: {len(garbled)}, third-party/stdlib paths: {len(third)}")
    for k in sorted(third):
        print(f"    {third[k]:5d}  {k}")
    with open(own_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# garbled package -> count\n")
        for k in sorted(garbled):
            f.write(f"{garbled[k]:5d}  {k}\n")
        f.write("\n# methods kept by name\n")
        for pkg, m in sorted(own_methods, key=lambda t: (t[1], t[0])):
            f.write(f"{m}\t{pkg}\n")
    print(f"  methods kept by name: {len(own_methods)} -> {own_path}")


if __name__ == "__main__":
    main()
