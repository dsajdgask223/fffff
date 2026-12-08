"""Read-only scan of a process memory for PE images / large data blobs.

Uses OpenProcess(QUERY_INFORMATION|VM_READ) + ReadProcessMemory only: no debugger
attach, no thread suspension, no writes.

usage: memscan.py <pid> <out.txt>
"""
import ctypes
import struct
import sys
from ctypes import wintypes

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
pid = int(sys.argv[1])
out_path = sys.argv[2]
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD)]


k32.OpenProcess.restype = wintypes.HANDLE
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [wintypes.HANDLE]

h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
if not h:
    print(f"OpenProcess failed: error {ctypes.get_last_error()}")
    sys.exit(1)


def pe_info(buf, off):
    """Validate a PE at buf[off:]; return dict or None."""
    if buf[off:off + 2] != b"MZ":
        return None
    e = struct.unpack_from("<I", buf, off + 0x3C)[0]
    if not (0x40 <= e < 0x400) or off + e + 0x108 > len(buf):
        return None
    if buf[off + e:off + e + 4] != b"PE\0\0":
        return None
    machine, nsec, ts = struct.unpack_from("<HHI", buf, off + e + 4)
    optsz, chars = struct.unpack_from("<HH", buf, off + e + 20)
    magic = struct.unpack_from("<H", buf, off + e + 24)[0]
    if magic not in (0x10B, 0x20B) or not (0 < nsec < 32) or not (0x40 <= optsz < 0x400):
        return None
    size_of_image = struct.unpack_from("<I", buf, off + e + 24 + 56)[0]
    names = []
    so = off + e + 24 + optsz
    for i in range(nsec):
        names.append(buf[so + i * 40:so + i * 40 + 8].rstrip(b"\0").decode("latin-1"))
    return dict(e=e, machine=machine, nsec=nsec, ts=ts, chars=chars, size=size_of_image, sections=names)


lines = []
regions = 0
read_bytes = 0
addr = 0
mbi = MBI()
CHUNK = 1 << 22
OVER = 0x1000
while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
    base = mbi.BaseAddress or 0
    size = mbi.RegionSize
    readable = (mbi.State == MEM_COMMIT and not (mbi.Protect & PAGE_GUARD) and not (mbi.Protect & PAGE_NOACCESS))
    if readable and size:
        regions += 1
        tname = {MEM_IMAGE: "IMAGE", MEM_MAPPED: "MAPPED", MEM_PRIVATE: "PRIVATE"}.get(mbi.Type, hex(mbi.Type))
        pos = 0
        carry = b""
        while pos < size:
            n = min(CHUNK, size - pos)
            buf = ctypes.create_string_buffer(n)
            got = ctypes.c_size_t(0)
            ok = k32.ReadProcessMemory(h, ctypes.c_void_p(base + pos), buf, n, ctypes.byref(got))
            if not ok or got.value == 0:
                break
            data = carry + buf.raw[:got.value]
            read_bytes += got.value
            i = 0
            while True:
                i = data.find(b"MZ", i)
                if i < 0:
                    break
                info = pe_info(data, i)
                if info:
                    va = base + pos - len(carry) + i
                    lines.append(f"PE  @0x{va:x}  {tname:7s} prot=0x{mbi.Protect:04x} machine=0x{info['machine']:x} "
                                 f"chars=0x{info['chars']:x} SizeOfImage=0x{info['size']:x} nsec={info['nsec']} "
                                 f"ts=0x{info['ts']:x} sections={info['sections']}")
                i += 2
            carry = data[-OVER:] if len(data) > OVER else data
            pos += got.value
    addr = base + size
    if addr >= 0x7FFFFFFF0000:
        break
k32.CloseHandle(h)

with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(f"pid={pid} regions_read={regions} bytes_read={read_bytes}\n")
    f.write("\n".join(lines) + "\n")
print(f"pid={pid} regions={regions} bytes={read_bytes} PE candidates={len(lines)} -> {out_path}")
