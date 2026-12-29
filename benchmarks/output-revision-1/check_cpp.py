"""Cross-architecture checks on our C++ sources. Never load an input as code."""
import json
import struct
import subprocess

from check_replay import sweep

NAMES = {
    "lab::Meter_int::bump_4f66d057": "_ZN3lab5MeterIiE4bumpEi",
    "lab::Meter_int::bump_f57a6cf2": "_ZN3lab5MeterIiE4bumpEs",
    "lab::combine_int": "_ZN3lab7combineIiEET_RKNS_5MeterIS1_EES5_",
    "lab::finish_abi_local": "_ZN3lab6finishB5localEi",
    "lab::Meter_int::operator_add_const": "_ZNK3lab5MeterIiEplEi",
}
VARIANTS = ("", "-plain", "-aps2", "-android", "-external", "-symbols")
ARCHITECTURES = ("arm", "aarch64", "arm64", "x86_64")
METHODS = {
    "Gauge": "_ZN5Gauge6updateEi",
    "ScaledGauge": "_ZN11ScaledGauge6updateEi",
}


def inputs(directory, images):
    classes = [(directory / ("gauge-" + variant)).resolve(strict=True)
               for variant in ("elf", "stripped", "arm64", "x86_64")]
    images.extend([("gauge", classes[0], METHODS["Gauge"]),
                   ("scaled-gauge", classes[0], METHODS["ScaledGauge"]),
                   ("static", classes[0], "_ZN5Gauge5scaleEi")])
    for arch in ARCHITECTURES:
        image = (directory / ("names-" + arch)).resolve(strict=True)
        images.append((image.name, image, "collect_ticks"))
    for arch in ("arm", "aarch64"):
        hierarchy = (directory / ("hier-" + arch)).resolve(strict=True)
        for name in ("use_animal", "use_shape"):
            images.append((arch + "-" + name, hierarchy, name))
        for suffix in VARIANTS:
            image = (directory / ("gauge-" + arch + suffix)).resolve(strict=True)
            classes.append(image)
            if suffix == "-symbols":
                for name, raw in METHODS.items():
                    images.append((arch + "-" + name, image, raw))
                images.append((arch + "-static", image, "_ZN5Gauge5scaleEi"))
    return classes


def read(exe, work, *args, unsupported=False):
    proc = subprocess.run([exe, *args, "--store", work / "store"],
                          capture_output=True, timeout=90)
    if not proc.stdout:
        raise RuntimeError(proc.stderr.decode(errors="replace")[-1000:])
    row = json.loads(proc.stdout)
    if proc.returncode and not (unsupported and row.get("status") == "unsupported"):
        raise RuntimeError(str(row)[:500])
    return row


def arity(text, name):
    """Count the outer arguments of one known call, ignoring casts and nested calls."""
    if text.count(name + "(") != 1:
        return None
    tail = text.split(name + "(", 1)[1]
    depth, count = 0, 1
    for i, char in enumerate(tail):
        if char == "(":
            depth += 1
        elif char == ")":
            if not depth:
                return count if tail[:i].strip() else 0
            depth -= 1
        elif char == "," and not depth:
            count += 1
    return None


def check_names(exe, work, images, bodies, candidate, report, checks, decompile):
    names = report["decoded_lookup"] = {}
    for label, image, _ in images:
        if not label.startswith("names-"):
            continue
        text = bodies[label]
        checks[label + "-decoded"] = "_ZN" not in text and all(
            text.count(name + "(") == 1 for name in NAMES)
        for name in NAMES:
            wanted = 1 if name == "lab::finish_abi_local" else 2
            checks[label + "-arity-" + name] = arity(text, name) == wanted
        if not candidate:
            continue
        found = names[label] = {}
        for name, mangled in NAMES.items():
            row = read(exe, work, "find-function", image, name)
            assert len(row["matches"]) == 1, (name, row)
            match = row["matches"][0]
            prefix = "_" if label in ("names-arm64", "names-x86_64") else ""
            assert match["name"] == prefix + mangled and match["decompilable"], (name, match)
            obj = decompile(exe, work, image, name)
            assert obj["address"] == match["address"] and name + "(" in obj["pseudocode"]
            found[name] = match["address"]
        assert len(set(found.values())) == len(NAMES)


def hierarchy(exe, work, image, rows, report, checks, candidate, decompile):
    arm = image.name == "gauge-arm" or image.name.startswith("gauge-arm-")
    info = read(exe, work, "classes", image, "--limit", "100",
                unsupported=arm and not candidate)
    gauges = {c["name"]: c for c in info.get("classes", []) if c["name"] in METHODS}
    report["hierarchies"][image.name] = dict(status=info["status"], classes=gauges)
    checks[image.name + "-inheritance"] = (
        info.get("abi") == "itanium" and len(gauges) == 2
        and gauges["ScaledGauge"]["bases"] == [{"name": "Gauge", "offset": 0, "virtual": False}]
        and all(c["source"] == "itanium_rtti" and c["vtables"] == c["slots"] == 1
                for c in gauges.values())
    )
    if not candidate or image.name in ("gauge-elf","gauge-stripped"):
        return
    arch, reg = ("arm", "arm_r") if arm else ("aarch64", "x")
    signed = image.name.endswith("-symbols")
    dispatch = report.setdefault("slot_targets", {})[image.name] = {}
    bodies = {}
    for name in METHODS:
        table, = read(exe, work, "class", image, name)["class"]["vtables"]
        slot, = table["slots"]
        address = slot["target"]
        assert slot["offset"] == "0x0" and int(address, 16) % (2 if arm else 4) == 0
        hit = read(exe, work, "function-at", image, address, "--detail", "full")
        assert hit["match"] == "entry", (image.name,address,hit)
        if not signed:
            assert "data_pointer" in hit["function"]["evidence"], hit
        obj = decompile(exe, work, image, address)
        text = obj["pseudocode"]
        assert address == obj["address"] and "return " in text, (image.name, address, text)
        dispatch[name] = address
        bodies[address] = text
        if signed:
            original = rows[arch + "-" + name]
            assert (address, text) == (original["address"], original["text"])
            obj_arg = obj["classes"]["signature"]["parameters"][0]
            assert obj_arg["implicit_object"] and obj_arg["location"] == reg + "0"
            assert obj_arg["object_evidence"] == {
                "kind": "vtable_slot", "address_point": table["address"], "slot": 0}
            # The original byte or word offset must be preserved also on a page
            # starting below the typed declaration.
            page = read(exe, work, "decompile", image, address, "--evidence",
                        "--detail", "full", "--offset", "1")
            assert page["lines"][0]["class_text"] == text.splitlines()[1]
    assert len(set(dispatch.values())) == len(METHODS)
    if not signed:
        report["cached_exports"][image.name] = sweep(exe, work, image, bodies)


def headers(bodies, checks):
    for arch, reg in [("arm", "arm_r"), ("aarch64", "x")]:
        for name in METHODS:
            key = arch + "-" + name
            text = bodies[key]
            checks[key + "-this"] = f"{name}::update({name}* {reg}0, int {reg}1)" in text
            access = "((uint32_t)arm_r0) + 4" if arch == "arm" else "((uint32_t *)x0)[2]"
            checks[key + "-offset"] = text.count(access) == 2
        static = bodies[arch + "-static"]
        checks[arch + "-static"] = "Gauge::scale(" in static and "Gauge*" not in static


def calls(arch, label, obj, report):
    word = 4 if arch == "arm" else 8
    receiver = "arm_r0" if word == 4 else "x0"
    animal = label.endswith("-use_animal")
    cls = "Animal" if animal else "Shape"
    expected = [5, 0] if animal else [2, 3]
    rows = obj.get("classes", {}).get("virtual_calls", [])
    report.setdefault("dispatch", {})[label] = [
        {key: row[key] for key in ("site", "class", "slot", "vtable_offset", "name", "basis")}
        for row in rows]
    text = obj["pseudocode"]
    return (
        f"{cls} const* {receiver}" in text
        and [row["slot"] for row in rows] == expected
        and all(row["class"] == cls and row["basis"] == "parameter_type"
                and int(row["vtable_offset"], 16) == row["slot"] * word
                and row["name"] + "(" in text for row in rows)
        and (not animal or ("Animal::describe(" in text and "Animal::speak(" in text))
    )


def rejected_tables(exe, work, image):
    """Damage our stripped Thumb fixture's dynamic metadata in memory."""
    data = image.read_bytes()
    assert data.startswith(b"\x7fELF\x01\x01") and image.name == "gauge-arm"
    start = struct.unpack_from("<I", data, 28)[0]
    stride, count = struct.unpack_from("<HH", data, 42)
    headers = [struct.unpack_from("<IIIIIIII", data, start + stride * i) for i in range(count)]
    _, pos, _, _, size, *_ = next(row for row in headers if row[0] == 2)
    tags = {struct.unpack_from("<I", data, at)[0]: at + 4 for at in range(pos, pos + size, 8)}
    va = struct.unpack_from("<I", data, tags[36])[0]
    base = next(off + va - addr for kind, off, addr, _, n, *_ in headers
                if kind == 1 and addr <= va < addr + n)
    first = struct.unpack_from("<I", data, base)[0]
    assert first % 4 == 0 and struct.unpack_from("<I", data, tags[35])[0] >= 8
    rejected = []
    for case, at, value in [("entry_size", tags[37], 8), ("truncated", tags[35], 5),
                            ("outside", tags[36], 0xfffffffc), ("bitmap_first", base, 3),
                            ("repeat", base + 4, first), ("unaligned", base, first + 2)]:
        copy = bytearray(data)
        struct.pack_into("<I", copy, at, value)
        invalid = work / ("invalid-relr-" + case)
        invalid.write_bytes(copy)
        row = read(exe, work, "classes", invalid)
        assert not row.get("classes") and row["status"] == "partial", (case, row)
        rejected.append(case)
    return rejected
