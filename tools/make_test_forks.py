#!/usr/bin/env python3
"""Test files for tools/test_rsrcfork.c and tools/test_binhex.c.

  python3 -I tools/make_test_forks.py <folder>

writes into <folder>:
  test.rsrc       a resource fork with three types and four resources
  test.rsrc.list  what test_rsrcfork must list for it
  test.data       a data fork with runs of one byte and of 0x90
  test.hqx        BinHex 4.0 of a file with test.data and test.rsrc as forks
  test.hqx.info   the header line test_binhex must print
Written from the format descriptions (Inside Macintosh: More Macintosh
Toolbox, the resource fork; BinHex 4.0), independent of rsrcfork.c and
binhex.c. Python 3, standard library only.
"""

import binascii
import os
import struct
import sys

RESOURCES = [  # type, id, name or None, bytes
    (b"STR ", 128, "greeting", b"\x05hello"),
    (b"STR ", 129, None, b"\x00"),
    (b"ICN#", 128, "icon", bytes(range(256))),
    (b"TEXT", -4000, None, b"Read me.\r" * 40),
]


def resource_fork(resources):
    data = b""
    offsets = []
    for _, _, _, body in resources:
        offsets.append(len(data))
        data += struct.pack(">I", len(body)) + body
    types = []
    for t, *_ in resources:
        if t not in types:
            types.append(t)
    names = b""
    refs = {t: [] for t in types}
    for (t, rid, name, _), off in zip(resources, offsets):
        if name is None:
            name_off = 0xFFFF
        else:
            name_off = len(names)
            names += bytes([len(name)]) + name.encode("ascii")
        refs[t].append(struct.pack(">hHI", rid, name_off, off & 0xFFFFFF) + b"\0\0\0\0")
    type_list_len = 2 + 8 * len(types)
    type_list = struct.pack(">H", len(types) - 1)
    ref_lists = b""
    for t in types:
        type_list += t + struct.pack(">HH", len(refs[t]) - 1, type_list_len + len(ref_lists))
        ref_lists += b"".join(refs[t])
    type_list_off = 28
    name_list_off = type_list_off + type_list_len + len(ref_lists)
    data_off = 256
    map_len = name_list_off + len(names)
    map_off = data_off + len(data)
    header = struct.pack(">IIII", data_off, map_off, len(data), map_len)
    rmap = header + b"\0" * 4 + b"\0\0" + b"\0\0" + struct.pack(">HH", type_list_off, name_list_off)
    rmap += type_list + ref_lists + names
    assert len(rmap) == map_len
    return header + b"\0" * (data_off - 16) + data + rmap


def listing(resources):
    out = []
    types = []
    for t, *_ in resources:
        if t not in types:
            types.append(t)
    for t in types:
        for rt, rid, name, body in resources:
            if rt == t:
                out.append("%s %6d %7d %s" % (t.decode("ascii"), rid, len(body), name or ""))
    return "\n".join(out) + "\n"


ALPHABET = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"


def rle90(raw):
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == 0x90:
            out += b"\x90\x00"
            i += 1
            continue
        n = 1
        while i + n < len(raw) and raw[i + n] == b and n < 255:
            n += 1
        if n >= 3:
            out += bytes([b, 0x90, n])
        else:
            out += bytes([b]) * n
        i += n
    return bytes(out)


def six_bit(data):
    out = bytearray()
    bits = 0
    nbits = 0
    for b in data:
        bits = (bits << 8) | b
        nbits += 8
        while nbits >= 6:
            nbits -= 6
            out.append(ALPHABET[(bits >> nbits) & 63])
    if nbits:
        out.append(ALPHABET[(bits << (6 - nbits)) & 63])
    return bytes(out)


def binhex(name, ftype, creator, flags, data, rsrc):
    def with_crc(b):
        return b + struct.pack(">H", binascii.crc_hqx(b, 0))
    nm = name.encode("ascii")
    head = bytes([len(nm)]) + nm + b"\0" + ftype + creator + struct.pack(">HII", flags, len(data), len(rsrc))
    raw = with_crc(head) + with_crc(data) + with_crc(rsrc)
    enc = b":" + six_bit(rle90(raw)) + b":"
    lines = [enc[i:i + 64] for i in range(0, len(enc), 64)]
    return b"(This file must be converted with BinHex 4.0)\r\n\r\n" + b"\r\n".join(lines) + b"\r\n"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    d = sys.argv[1]
    rsrc = resource_fork(RESOURCES)
    data = b"start" + b"\x00" * 300 + b"\x90" * 7 + b"x\x90y" + bytes(range(256)) + b"end"
    with open(os.path.join(d, "test.rsrc"), "wb") as f:
        f.write(rsrc)
    with open(os.path.join(d, "test.rsrc.list"), "w") as f:
        f.write(listing(RESOURCES))
    with open(os.path.join(d, "test.data"), "wb") as f:
        f.write(data)
    with open(os.path.join(d, "test.hqx"), "wb") as f:
        f.write(binhex("Test File", b"TEXT", b"ttxt", 0x0100, data, rsrc))
    with open(os.path.join(d, "test.hqx.info"), "w") as f:
        f.write("name 'Test File' type TEXT creator ttxt flags 0100 data %d rsrc %d\n" % (len(data), len(rsrc)))


main()
