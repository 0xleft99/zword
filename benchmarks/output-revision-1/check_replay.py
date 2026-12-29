"""CLI checks on images built locally from thumb.S and messages.S."""
import base64
import hashlib
import json
import struct
import subprocess


def sweep(exe, work, image, expected):
    """Compare a cold sweep and export in a second process from its store."""
    results = []
    for pass_name in ("cold", "warm"):
        path = work / (image.name + "-" + pass_name + ".tsv")
        proc = subprocess.run([str(exe), "sweep-export", str(image), "--output", str(path),
                               "--store", str(work / "sweeps"), "--workers", "1"],
                              capture_output=True, timeout=180)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode("utf8", errors="replace")[-1400:])
        results.append(path.read_bytes())
    assert results[0] == results[1], f"export mismatch for {image.name}"
    found = set()
    for line in results[1].splitlines():
        address, _, encoded, metadata = line.split(b"\t")
        key = address.decode("ascii")
        if key in expected:
            assert key not in found
            found.add(key)
            body = base64.b64decode(encoded, validate=True).decode("utf8")
            assert body.rstrip("\n") == expected[key].rstrip("\n"), (key, body, expected[key])
            assert json.loads(metadata)["graph_artifact_id"]
    assert found == expected.keys(), (image.name, found, expected.keys())
    return dict(rows=len(found), sha256=hashlib.sha256(results[0]).hexdigest())


def controls(image, work):
    """Make negative controls only from our little-endian Mach-O test dylib."""
    original = image.read_bytes()
    assert original.startswith(b"\xcf\xfa\xed\xfe") and b"window title\0" in original
    position = 32
    for _ in range(struct.unpack_from("<I", original, 16)[0]):
        cmd, size = struct.unpack_from("<II", original, position)
        if cmd == 25 and original[position + 8:position + 24].rstrip(b"\0") == b"__DATA_CONST":
            break
        position += size
    else:
        raise ValueError("__DATA_CONST not found")
    count, flags = struct.unpack_from("<II", original, position + 64)
    assert flags & 0x10
    sections = {}
    for i in range(count):
        entry = position + 72 + i * 80
        name, _, va, length, offset = struct.unpack_from("<16s16sQQI", original, entry)
        sections[name.rstrip(b"\0")] = (entry, va, length, offset)
    entry, _, length, slot = sections[b"__const"]
    _, target, size, row = sections[b"__cfstring"]
    assert length == 8 and size == 32 and struct.unpack_from("<I", original, slot)[0] == target
    for name, at, value in [
        ("writable", position + 68, flags & ~0x10),
        ("interior", slot, target + 8),
        ("invalid_flags", row + 8, 0),
        ("wrong_section", entry + 64, 6),  # S_NON_LAZY_SYMBOL_POINTERS
    ]:
        data = bytearray(original)
        struct.pack_into("<I", data, at, value)
        path = work / (image.name + "-" + name)
        path.write_bytes(data)
        yield name, path
