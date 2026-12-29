#!/usr/bin/env python3
"""Synthetic DEX 039 writer. No input files, Android SDK, or external data."""
import hashlib
import struct
import zlib
import zipfile
from pathlib import Path

MIB = 1 << 20


def unsigned(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return out


def align(n):
    return (n + 3) & ~3


def generate(path: Path, padding: int, rows: int):
    """One static ()V method, with a large unreferenced sorted string before it.

    The code item is physically after the string. This is not a small DEX
    followed by a big trailer. All offsets, table entries and checksums match.
    """
    assert rows >= 2 and padding >= 1
    strings = [b"LStream;", b"Ljava/lang/Object;", b"V", b"work"]
    start = 196
    raw = bytearray()
    string_offsets = []
    for value in strings:
        string_offsets.append(start + len(raw))
        raw.extend(unsigned(len(value)) + value + b"\0")
    string_offsets.append(start + len(raw))
    raw.extend(unsigned(padding))
    class_data = start + len(raw) + padding + 1
    encoded = bytes([0, 0, 1, 0, 0, 9])
    code = align(class_data + len(encoded) + 1)
    while code != align(class_data + len(encoded) + len(unsigned(code))):
        code = align(class_data + len(encoded) + len(unsigned(code)))
    map_offset = align(code + 16 + 2 * rows)
    sections = [(0, 1, 0), (1, 5, 112), (2, 3, 132), (3, 1, 144),
                (5, 1, 156), (6, 1, 164), (0x2002, 5, start),
                (0x2000, 1, class_data), (0x2001, 1, code), (0x1000, 1, map_offset)]
    size = map_offset + 4 + 12 * len(sections)
    header = bytearray(start)
    header[:8] = b"dex\n039\0"
    struct.pack_into("<20I", header, 32, size, 112, 0x12345678, 0, 0,
                     map_offset, 5, 112, 3, 132, 1, 144, 0, 0, 1, 156, 1, 164,
                     size - start, start)
    struct.pack_into("<5I", header, 112, *string_offsets)
    struct.pack_into("<3I", header, 132, 0, 1, 2)
    struct.pack_into("<3I", header, 144, 2, 2, 0)
    struct.pack_into("<HHI", header, 156, 0, 0, 3)
    struct.pack_into("<8I", header, 164, 0, 1, 1, 0, 0xFFFFFFFF, 0, class_data, 0)
    with path.open("x+b") as f:
        f.write(header)
        f.write(raw)
        for i in range(0, padding, MIB):
            f.write(b"z" * min(padding - i, MIB))
        f.write(b"\0")
        assert f.tell() == class_data
        f.write(encoded + unsigned(code))
        f.write(bytes(code - f.tell()))
        f.write(struct.pack("<HHHHII", 1, 0, 0, 0, 0, rows))
        f.write(b"\x12\x10")  # const/4 v0, 1
        for i in range(0, rows - 2, 65536):
            f.write(b"\xb0\0" * min(rows - 2 - i, 65536))  # add-int/2addr v0, v0
        f.write(b"\x0e\0")  # return-void
        f.write(bytes(map_offset - f.tell()))
        f.write(struct.pack("<I", len(sections)))
        for kind, count, at in sections:
            f.write(struct.pack("<HHII", kind, 0, count, at))
        assert f.tell() == size
        f.seek(32)
        signature = hashlib.sha1()
        while data := f.read(MIB):
            signature.update(data)
        f.seek(12)
        f.write(signature.digest())
        f.seek(12)
        checksum = 1
        while data := f.read(MIB):
            checksum = zlib.adler32(data, checksum)
        f.seek(8)
        f.write(struct.pack("<I", checksum))
    return {"size": size, "first": code + 16, "rows": rows, "last": code + 14 + 2 * rows}


def manifest():
    none = 0xFFFFFFFF

    def words(*nums):
        return struct.pack("<" + "I" * len(nums), *nums)

    def chunk(kind, head, data):
        data += bytes((-len(data)) % 4)
        return struct.pack("<HHI", kind, len(head) + 8,
                           8 + len(head) + len(data)) + head + data

    strings = (b"manifest", b"package", b"synthetic.stream")
    buf, offsets = b"", []
    for s in strings:
        offsets.append(len(buf))
        buf += bytes([len(s), len(s)]) + s + b"\0"
    pool = chunk(1, words(3, 0, 0x100, 40, 0), words(*offsets) + buf)
    node = words(1, none)
    start = chunk(0x102, node, words(none, 0, 0x00140014, 1, 0, none, 1, 2, 0x03000008, 2))
    end = chunk(0x103, node, words(none, 0))
    return chunk(3, b"", pool + start + end)


def package(path: Path, files):
    """Only the archive and DEX pathways are under test. Never install this."""
    with zipfile.ZipFile(path, "x", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        z.writestr("AndroidManifest.xml", manifest())
        for index, dex in enumerate(files):
            z.write(dex, f"classes{index + 1 if index else ''}.dex")

def signed(n):
    out = bytearray()
    while True:
        value = n & 127
        n >>= 7
        if (value < 64 and n == 0) or (value >= 64 and n == -1):
            out.append(value)
            return out
        out.append(value | 128)


def catch_table(path: Path, short=530, shared=650, typed=17311):
    """Generate ordered disjoint try ranges, and a shared final handler.

    Its start is addressable by the 16-bit try_item handler_off. Its body
    crosses that boundary. Each typed catch names a distinct class reference.
    """
    assert 512 < short and shared > 1 and short + shared <= 65535
    assert 16 < typed < 65530
    strings = [f"LCatch{i:05d};".encode() for i in range(typed)]
    strings.extend([b"LStream;", b"Ljava/lang/Object;", b"V", b"work"])
    types = typed + 3
    type_off = 112 + 4 * len(strings)
    proto_off = type_off + 4 * types
    method_off = proto_off + 12
    class_off = method_off + 8
    start = class_off + 32
    buf = bytearray(start)
    for i, value in enumerate(strings):
        struct.pack_into("<I", buf, 112 + 4*i, len(buf))
        buf.extend(unsigned(len(value)) + value + b"\0")
        if i < types:
            struct.pack_into("<I", buf, type_off + 4*i, i)
    struct.pack_into("<3I", buf, proto_off, typed+2, typed+2, 0)
    struct.pack_into("<HHI", buf, method_off, typed, 0, typed+3)
    class_data = len(buf)
    struct.pack_into("<8I", buf, class_off, typed, 1, typed+1, 0, 0xFFFFFFFF, 0, class_data, 0)
    buf.extend(b"\0\0\1\0\0\x09")
    code = align(len(buf) + 1)
    while code != align(len(buf) + len(unsigned(code))):
        code = align(len(buf) + len(unsigned(code)))
    buf.extend(unsigned(code))
    buf.extend(bytes(code - len(buf)))
    regions = short + shared
    entry = regions + 1
    units = entry + 2 * (short + typed + 1)
    buf.extend(struct.pack("<HHHHII", 1, 0, 0, regions, 0, units))
    buf.extend(b"\0\0" * regions + b"\x0e\0")
    buf.extend(b"\x0d\0\x0e\0" * (short + typed + 1))
    buf.extend(bytes(align(len(buf)) - len(buf)))
    handlers = unsigned(short + 1)
    for i in range(short):
        buf.extend(struct.pack("<IHH", i, 1, len(handlers)))
        handlers.extend(b"\0" + unsigned(entry + 2*i))
    start_final = len(handlers)
    for i in range(short, regions):
        buf.extend(struct.pack("<IHH", i, 1, start_final))
    final_offset = len(buf) + start_final
    handlers.extend(signed(-typed))
    body = len(buf) + len(handlers)
    first_target = entry + 2 * short
    for i in range(typed):
        handlers.extend(unsigned(i) + unsigned(first_target + 2*i))
    handlers.extend(unsigned(first_target + 2*typed))
    buf.extend(handlers)
    end = len(buf)
    buf.extend(bytes(align(end) - end))
    map_offset = len(buf)
    sections = [(0, 1, 0), (1, len(strings), 112), (2, types, type_off), (3, 1, proto_off),
                (5, 1, method_off), (6, 1, class_off), (0x2002, len(strings), start),
                (0x2000, 1, class_data), (0x2001, 1, code), (0x1000, 1, map_offset)]
    buf.extend(struct.pack("<I", len(sections)))
    for kind, count, at in sections:
        buf.extend(struct.pack("<HHII", kind, 0, count, at))
    buf[:8] = b"dex\n039\0"
    struct.pack_into("<20I", buf, 32, len(buf), 112, 0x12345678, 0, 0,
                     map_offset, len(strings), 112, types, type_off, 1, proto_off, 0, 0,
                     1, method_off, 1, class_off, len(buf)-start, start)
    buf[12:32] = hashlib.sha1(buf[32:], usedforsecurity=False).digest()
    struct.pack_into("<I", buf, 8, zlib.adler32(buf[12:]))
    with path.open("xb") as output:
        output.write(buf)
    return dict(short=short, typed=typed, regions=regions, rows=units, first=first_target,
                handler_file_offset=final_offset, body=body, end=end)


def shared_switch(path: Path, *, sparse=False, uses=1024, cases=65535):
    """Repeated users, one payload. The final key reaches each user's own return."""
    assert uses >= 2 and uses % 2 == 0 and 96 < cases <= 65535
    table = 2 + 5 * uses
    code = bytearray(struct.pack("<H", 0x0012))  # const/4 v0, 0
    for i in range(uses):
        at = 1 + 5 * i
        # Fall through to a goto that skips the adjacent return.
        code.extend(struct.pack("<HiHH", 0x2c if sparse else 0x2b, table - at, 0x0228, 0x000e))
    code.extend(struct.pack("<H", 0x000e))
    assert len(code) == table * 2
    code.extend(struct.pack("<HH", 0x200 if sparse else 0x100, cases))
    first_key = -70000
    if sparse:
        for k in range(cases):
            code.extend(struct.pack("<i", first_key + k * 2))
    else:
        code.extend(struct.pack("<i", first_key))
    code.extend(struct.pack("<i", 3) * (cases-1))
    code.extend(struct.pack("<i", 4))
    info = generate(path, 32, len(code) // 2)
    data = bytearray(path.read_bytes())
    data[info["first"]:info["last"] + 2] = code
    assert len(data) == info["size"]
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    path.write_bytes(data)
    return dict(uses=uses, cases=cases, units=len(code)//2, table=table, first=info["first"],
                first_key=first_key, sparse=sparse)
