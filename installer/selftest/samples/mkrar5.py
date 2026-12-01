"""Writes a valid RAR5 archive with STORED (uncompressed) files - enough to test the container + CRC path."""
import os, sys, zlib, struct

def vint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def block(htype, hflags, specific, data_size=None):
    body = vint(htype) + vint(hflags | (0x2 if data_size is not None else 0))
    if data_size is not None:
        body += vint(data_size)
    body += specific
    size = vint(len(body))
    crc = struct.pack("<I", zlib.crc32(size + body) & 0xFFFFFFFF)
    return crc + size + body

def make(archive, root):
    out = bytearray(b"Rar!\x1a\x07\x01\x00")
    out += block(1, 0, vint(0))                                   # main header, no archive flags
    for dirpath, _dirs, files in os.walk(root):
        for fn in sorted(files):
            full = os.path.join(dirpath, fn)
            name = os.path.relpath(full, root).replace(os.sep, "/").encode("utf-8")
            data = open(full, "rb").read()
            spec = (vint(0x4)                                     # file flags: CRC32 present
                    + vint(len(data))                             # unpacked size
                    + vint(0x20)                                  # attributes
                    + struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF)
                    + vint(0)                                     # compression info: method 0 = store
                    + vint(1)                                     # host OS: unix
                    + vint(len(name)) + name)
            out += block(2, 0, spec, data_size=len(data)) + data
    out += block(5, 0, vint(0))                                   # end of archive
    open(archive, "wb").write(bytes(out))

make(sys.argv[1], sys.argv[2])
