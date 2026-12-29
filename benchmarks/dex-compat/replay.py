"""Bounded semantic check of the printed operations used by Probe.java.

Only the fixed corpus below is in scope. Never evaluate source text. Unknown
operations, missing labels and unrecognized call forms fail the comparison.
"""
import re
import struct


def signed(value, width=32):
    mask = 1 << (width - 1)
    return ((value + mask) % (2 * mask)) - mask


def f32(bits):
    return struct.unpack("<f", struct.pack("<i", bits))[0]


def bits32(value):
    return struct.unpack("<i", struct.pack("<f", value))[0]


def java_div(x, y):
    quotient = abs(x) // abs(y)
    return -quotient if (x < 0) != (y < 0) else quotient


def operation(op, x, y):
    if op.endswith("_float"):
        return bits32({"mul_float": lambda: f32(x) * f32(y),
                       "sub_float": lambda: f32(x) - f32(y)}[op]())
    if op == "aget":
        if not 0 <= y < len(x):
            raise IndexError(y)
        return x[y]
    result = {
        "add_int": lambda: x + y, "sub_int": lambda: x - y,
        "mul_int": lambda: x * y, "div_int": lambda: java_div(x, y),
        "xor_int": lambda: x ^ y, "and_int": lambda: x & y,
        "ushr_int": lambda: (x & 0xffffffff) >> (y & 31),
        "xor_long": lambda: x ^ y, "shl_long": lambda: x << (y & 63),
    }[op]()
    return signed(result, 64 if op.endswith("_long") else 32)


def execute(methods, name, args, depth=0):
    if depth > 3:
        raise ValueError("unexpected recursion")
    item, lines = methods[name]
    n = item["registers_size"]
    assert item["ins_size"] == len(args)
    state = {f"v{n - len(args) + i}": value for i, value in enumerate(args)}
    rows = {line["unit_offset"]: line for line in lines}
    assert len(rows) == len(lines)
    handlers = [line["exception_region"] for line in lines if "exception_region" in line]

    def reg(expr):
        match = re.fullmatch(r"wide\((v[0-9]+)\)", expr)
        return match[1] if match else expr

    def read(expr):
        return int(expr) if re.fullmatch(r"-?\d+", expr) else state[reg(expr)]

    pc = 0
    for _ in range(256):
        row = rows[pc]
        text = row["text"]
        if jump := re.fullmatch(r"goto L(\d+);", text):
            pc = int(jump[1])
            continue
        if test := re.fullmatch(r"if \((v\d+) ([=!<>]=?|==) (v\d+|0)\) goto L(\d+); else goto L(\d+);", text):
            x, y = read(test[1]), read(test[3])
            yes = {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y,
                   ">": x > y, ">=": x >= y}[test[2]]
            pc = int(test[4 if yes else 5])
            continue
        if switch := re.fullmatch(r"switch \((v\d+)\) \{((?: case -?\d+: goto L\d+;)+) default: goto L(\d+); \}", text):
            pairs = re.findall(r" case (-?\d+): goto L(\d+);", switch[2])
            cases = {int(key): int(target) for key, target in pairs}
            assert len(cases) == len(pairs)
            pc = cases.get(read(switch[1]), int(switch[3]))
            continue
        if result := re.fullmatch(r"return (.+);", text):
            return read(result[1])
        if put := re.fullmatch(r"aput\((v\d+), (v\d+), (v\d+)\);", text):
            target, index = read(put[1]), read(put[2])
            assert 0 <= index < len(target)
            target[index] = read(put[3])
        elif move := re.fullmatch(r"(.+?) = (.+);", text):
            dest, expression = reg(move[1]), move[2]
            if call := re.fullmatch(r'invoke-static method@\d+ owner="([^"]+)" name="([^"]+)" (?:proto@\d+="\(II\)I" )?\(scalar\((v\d+)\), scalar\((v\d+)\)\)', expression):
                state[dest] = execute(methods, (call[1], call[2]), [read(call[3]), read(call[4])], depth + 1)
            elif literal := re.fullmatch(r"const32\((-?\d+)\)", expression):
                state[dest] = signed(int(literal[1]))
            elif convert := re.fullmatch(r"int_to_long\((v\d+)\)", expression):
                state[dest] = signed(read(convert[1]))
            elif binary := re.fullmatch(r"([a-z_]+)\((.+), (.+)\)", expression):
                try:
                    state[dest] = operation(binary[1], read(binary[2]), read(binary[3]))
                except ZeroDivisionError:
                    targets = [target["target_unit"] for region in handlers
                               if region["start_unit"] <= pc < region["end_unit_exclusive"]
                               for target in region["targets"]
                               if target.get("descriptor_preview") == "Ljava/lang/ArithmeticException;"]
                    if len(targets) != 1:
                        raise
                    pc = targets[0]
                    continue
            else:
                state[dest] = read(expression)
        elif text != "nop;":
            raise ValueError(text)
        pc += row["code_units"]
    raise ValueError("exceeded execution budget")


def compare(methods, oracle):
    # Column positions are defined by Oracle.java. One call to change has
    # two observations, the return value and the caller's modified array.
    probes = [
        ("LProbe;", "mix", 2), ("LPeer;", "mix", 3), ("LProbe;", "diff", 4),
        ("LProbe;", "select", 5), ("LProbe;", "loop", 6), ("LProbe;", "divide", 7),
        ("LProbe;", "widen", 8), ("LProbe;", "change", 9), ("LProbe;", "scale", 11),
        ("LProbe;", "call", 12), ("LProbe;", "packed", 13),
    ]
    result = {}
    for owner, method, column in probes:
        name = owner, method
        key = ".".join(name)
        report = result[key] = {"matched": 0, "failed": 0, "unverified": 0}
        for case in oracle:
            x, y = case[:2]
            if name not in methods:
                report["unverified"] += 1
                continue
            try:
                args = [[x], y] if method == "change" else [x, y]
                if method == "scale":
                    args = [bits32(x), bits32(y)]
                value = execute(methods, name, args)
                want = case[column]
                if method == "change":
                    value = (value, args[0][0])
                    want = (want, case[column + 1])
                if value != want:
                    raise AssertionError(f"{value} != {want}")
                report["matched"] += 1
            except (KeyError, ValueError, AssertionError, ArithmeticError, IndexError, TypeError) as exc:
                report["failed"] += 1
                report.setdefault("first_failure", f"{x}, {y} -> {type(exc).__name__} {exc}")
    return result
