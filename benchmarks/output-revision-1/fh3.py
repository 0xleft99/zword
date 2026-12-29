"""Synthetic, static-only x64 typed catch for #128. No sample is run.

Model the frame and IP map of a local clang++ -target x86_64-windows-msvc
-O2 -fexceptions -fcxx-exceptions -S experiment. The protected operation
and the warning function are stand-ins. The catch is a separate row.
"""
from struct import pack, pack_into

from check_index import pe_layout


def guarded():
    data = pe_layout()

    def put(rva, blob):
        start = rva - (0xe00 if rva < 0x2000 else 0x1c00)
        assert 512 <= start <= len(data) - len(blob)
        data[start:start + len(blob)] = blob

    def words(rva, *values):
        put(rva, pack("<" + "I" * len(values), *values))

    # Export and import directories.
    words(0x200c, 0x2060, 1, 1, 1, 0x2028, 0x2030, 0x2038)
    words(0x2028, 0x1000, 0, 0x2040)
    put(0x2040, b"guarded\0")
    put(0x2060, b"errors.dll\0")
    words(0x2080, 0x20b0, 0, 0, 0x2100, 0x20d0)
    for table in (0x20b0, 0x20d0):
        put(table, pack("<QQ", 0x2120, 0))
    put(0x2100, b"VCRUNTIME140.dll\0")
    put(0x2120, b"\0\0__CxxFrameHandler3\0")
    put(0x11a0, b"\xff\x25" + pack("<i", 0x20d0 - 0x11a6))

    # int guarded(int n) { try { perform(n); return 1; }
    #   catch (const Error& e) { warn(e.describe()); return -1; } }
    parent = bytearray.fromhex("55 4883ec40 488d6c2440 48c745f0feffffff c745ec01000000")
    call = 0x1000 + len(parent)
    parent += b"\xe8" + pack("<i", 0x1140 - (call + 5))
    resume = 0x1000 + len(parent)
    parent += bytes.fromhex("8b45ec 4883c440 5d c3")
    put(0x1000, parent)
    put(0x1140, b"\xc3")
    put(0x1180, b"\xc3")

    catch = bytearray.fromhex("4889542410 55 4883ec20 488d6a40 488b4df8 488b01 ff10 4889c1")
    catch += b"\xe8" + pack("<i", 0x1180 - (0x1080 + len(catch) + 5))
    catch += bytes.fromhex("c745ecffffffff")
    # The parent reloads the stored result. The handler's own return
    # register points to that reload, an address, not the value -1.
    catch += b"\x48\x8d\x05" + pack("<i", resume - (0x1080 + len(catch) + 7))
    catch += bytes.fromhex("4883c420 5d c3")
    put(0x1080, catch)
    pack_into("<II", data, 0x98 + 112 + 3 * 8, 0x2200, 24)
    words(0x2200, 0x1000, 0x1000 + len(parent), 0x2240, 0x1080, 0x1080 + len(catch), 0x2260)
    put(0x2240, bytes.fromhex("19 0a 03 45 0a03 0572 0150 0000"))
    words(0x224c, 0x11a0, 0x2280)
    put(0x2260, bytes.fromhex("19 0a 02 00 0a32 0650"))
    words(0x2268, 0x11a0, 0x2280)
    words(0x2280, 0x19930522, 2, 0x22b0, 1, 0x22c0, 4, 0x2300, 48, 0, 1)
    words(0x22b0, 0xffffffff, 0, 0xffffffff, 0)
    words(0x22c0, 0, 0, 1, 1, 0x22e0)
    words(0x22e0, 8, 0x2340, 56, 0x1080, 56)
    words(0x2300, 0x1000, 0xffffffff, call + 1, 0, resume + 1, 0xffffffff, 0x1080, 1)
    put(0x2350, b".?AUError@@\0")
    return data
