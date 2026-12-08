"""List the members of the tar stream stored in an OCB1 cache blob and preview
the start of matching members. Read-only; nothing is written to disk.

usage: tarpeek.py <blob> [member_substring]
"""
import io
import sys
import tarfile

data = open(sys.argv[1], "rb").read()
if data[:4] == b"OCB1":
    data = data[5:]
tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
want = sys.argv[2].lower() if len(sys.argv) > 2 else None
for m in tf.getmembers():
    print("%9d  %s" % (m.size, m.name))
    if want and m.isfile() and want in m.name.lower():
        f = tf.extractfile(m)
        head = f.read(600)
        body = f.read() or b""
        sample = head + body[:65536]
        printable = sum(1 for c in sample if c in (9, 10, 13) or 32 <= c < 127) / max(1, len(sample))
        print("   printable=%.2f  lines_in_head=%d" % (printable, head.count(b"\n")))
        print("   " + "".join(chr(c) if 32 <= c < 127 else "." for c in head[:600]))
