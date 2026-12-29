"""Small, file-backed metadata layouts for #188 and #197. Never execute them."""
import struct

from check_profiles import invoke


def split_text(parent=b"__TEXT.2", recorded=b"__TEXT"):
    """An arm64 Mach-O entry and two additional LC_FUNCTION_STARTS rows."""
    data = bytearray(0x2100)
    base = 0x100000000
    at = 32
    for name, offset, code, length in [(b"__TEXT", 0, 0x200, 8), (parent, 0x1000, 0x1000, 24),
                                       (b"__LINKEDIT", 0x2000, None, 0)]:
        count = int(code is not None)
        size = 72 + count * 80
        mapped = 0x1000 if count else 0x100
        prot = 5 if count else 1
        struct.pack_into("<II16s4Q4I", data, at, 0x19, size, name, base + offset, mapped,
                         offset, mapped, prot, prot, count, 0)
        if code is not None:
            struct.pack_into("<16s16sQQ8I", data, at + 72, b"__text", recorded,
                             base + code, length, code, 2, 0, 0, 0x80000400, 0, 0, 0)
        at += size
    struct.pack_into("<IIQQ", data, at, 0x80000028, 24, 0x200, 0)
    starts = bytes.fromhex("8004 801c 10 00")  # +512, +3584, +16, end
    struct.pack_into("<4I", data, at + 24, 0x26, 16, 0x2000, len(starts))
    struct.pack_into("<8I", data, 0, 0xfeedfacf, 0x0100000c, 0, 2, 5, at + 40 - 32, 0, 0)
    data[0x2000:0x2000 + len(starts)] = starts
    for pos, value in [(0x200, 1), (0x1000, 2), (0x1010, 3)]:
        struct.pack_into("<II", data, pos, 0x52800000 | (value << 5), 0xd65f03c0)
    return data


def pe_layout():
    """PE32+ with an empty text area and space for read-only tables."""
    data = bytearray(0x3400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    struct.pack_into("<4s2H3I2H", data, 0x80, b"PE", 0x8664, 2, 0, 0, 0, 240, 0x2022)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20b)
    struct.pack_into("<IIIQII", data, opt + 12, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 512)
    struct.pack_into("<IIIH", data, opt + 56, 0x5000, 512, 0, 3)
    struct.pack_into("<5I", data, opt + 108, 16, 0x2000, 128, 0x2080, 40)
    for index, (name, rva, raw, size, flags) in enumerate([
            (b".text", 0x1000, 512, 512, 0x60000020),
            (b".rdata", 0x2000, 1024, 0x3000, 0x40000040)]):
        struct.pack_into("<8s6I2HI", data, opt + 240 + 40 * index, name, size,
                         rva, size, raw, 0, 0, 0, 0, flags)
    return data


def long_names(length=1341):
    """A decorated name followed by an ordinary one in both tables."""
    assert 0 < length < 0x1400
    data = pe_layout()
    # A reference to the second import slot, then a separate RET.
    struct.pack_into("<2siB", data, 0x200, b"\xff\x15", 0x20d8 - 0x1006, 0xc3)
    data[0x210] = 0xc3
    struct.pack_into("<7I", data, 0x40c, 0x2060, 1, 2, 2, 0x2028, 0x2030, 0x2038)
    struct.pack_into("<4IHH", data, 0x428, 0x1000, 0x1010, 0x2200, 0x2040, 0, 1)
    struct.pack_into("<16s", data, 0x440, b"AfterLongName")
    struct.pack_into("<16s", data, 0x460, b"fixture.dll")
    struct.pack_into("<5I", data, 0x480, 0x20b0, 0, 0, 0x2100, 0x20d0)
    for table in (0x4b0, 0x4d0):
        struct.pack_into("<QQQ", data, table, 0x3800, 0x2120, 0)
    struct.pack_into("<16s", data, 0x500, b"example.dll")
    struct.pack_into("<H16s", data, 0x520, 0, b"AfterLongImport")
    name = b"?" + b"A" * (length - 1)
    data[0x600:0x600 + length] = name
    data[0x1c02:0x1c02 + length] = name
    return data


def fixtures(directory):
    layouts = {"numbered": split_text(), "malformed": split_text(b"__TEXT.2x"),
               "long": long_names()}
    paths = {}
    for name, data in layouts.items():
        path = directory / (name + ".bin")
        path.write_bytes(data)
        paths[name] = path
    return paths


def measure(exe, store, files):
    output = {}
    for key in ("numbered", "malformed"):
        report = invoke(exe, store, "function-coverage", files[key])
        index = report["index"]
        reasons = index["completeness"]["reasons"]
        output[key] = dict(functions=index["functions"], index_id=index["index_id"],
                           bytes=report["coverage"]["attributed_bytes"],
                           skipped=any("invalid Mach-O instruction" in item.get("warning", "")
                                       for item in reasons))
    found = invoke(exe, store, "find-function", files["long"], "AfterLongName", "--detail", "full")
    binary = found["binary_id"]
    pe = output["long"] = dict(found=found["total"], index_id=found["index"]["index_id"])
    for table in ("imports", "exports"):
        result = invoke(exe, store, "pe-" + table, binary)
        pe[table] = dict(status=result["status"], lengths=[
            len(item["name"]["text"]) for item in result["records"]])
    body = invoke(exe, store, "decompile", files["long"], "0x140001000", "--no-pdb")
    pe["import_call"] = "AfterLongImport(" in body["pseudocode"]
    return output


def checks(indexes):
    numbered, malformed, pe = (indexes[key] for key in ("numbered", "malformed", "long"))
    return {
        "numbered-text": numbered["functions"] == 3 and numbered["bytes"] == 32 and not numbered["skipped"],
        "bad-text-suffix": malformed["functions"] == 1 and malformed["bytes"] == 8 and malformed["skipped"],
        "long-import": pe["imports"] == {"status": "complete", "lengths": [1341, 15]},
        "long-export": pe["exports"] == {"status": "complete", "lengths": [1341, 13]},
        "after-long-export": pe["found"] == 1,
        "after-long-import": pe["import_call"],
    }
