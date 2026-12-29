"""Run a closed subset of the printed JVM slot expressions for LocalPaths.

No Python eval, class loading from the input archive or inferred operand
reordering. A new printed operation must acquire a tested interpretation.
"""
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dex-compat"))
from replay import java_div, signed

EDGES = (-2147483648, -30000, -127, -32, -3, -2, -1, 0, 1, 2,
         3, 31, 32, 63, 9999, 2147483647)
OUTPUT = struct.Struct(">iiiiiqdiii")


def pairs():
    for x in EDGES:
        for y in EDGES:
            yield x, y
    state = 20261227
    for _ in range(8192):
        x = signed(state * 1664525 + 1013904223)
        state = signed(x * 1664525 + 1013904223)
        yield x, state


def decode(text):
    if m := re.fullmatch(r"if (if_icmple|if_icmpge)\((s\d+), (s\d+)\) goto L(\d+) else goto L(\d+)", text):
        return (m[1], None, m[2], m[3], int(m[4]), int(m[5]))
    if m := re.fullmatch(r"switch (s\d+) \{ (.+) \}", text):
        table = {}
        for pair in m[2].split(", "):
            label, target = pair.split(": L")
            key = None if label == "default" else int(label)
            assert key not in table
            table[key] = int(target)
        assert None in table
        return ("switch", None, m[1], table)
    if m := re.fullmatch(r"goto L(\d+)", text):
        return ("goto", None, int(m[1]))
    if m := re.fullmatch(r"return (s\d+)", text):
        return ("return", None, m[1])
    if m := re.fullmatch(r"([sl]\d+) = ([sl]\d+|-?\d+)", text):
        return ("move", m[1], m[2] if m[2][0] in "sl" else int(m[2]))
    if m := re.fullmatch(r"(l\d+) = iinc\((l\d+), (-?\d+)\)", text):
        assert m[1] == m[2]
        return ("iinc", m[1], m[2], int(m[3]))
    if m := re.fullmatch(r"(s\d+) = (\w+)\((s\d+), (s\d+)\)", text):
        assert m[2] in OPERATIONS
        return (m[2], m[1], m[3], m[4])
    if m := re.fullmatch(r"iastore\((s\d+), (s\d+), (s\d+)\)", text):
        return ("iastore", None, m[1], m[2], m[3])
    raise ValueError("Unsupported slot expression in LocalPaths " + repr(text))


def load(array, index):
    assert 0 <= index < len(array)
    return array[index]


OPERATIONS = {
    "iadd": lambda x, y: signed(x + y),
    "isub": lambda x, y: signed(x - y),
    "ixor": lambda x, y: signed(x ^ y),
    "imul": lambda x, y: signed(x * y),
    "iushr": lambda x, y: signed((x & 0xffffffff) >> (y & 31)),
    "iand": lambda x, y: signed(x & y),
    "idiv": lambda x, y: signed(java_div(x, y)),
    "lshl": lambda x, y: signed(x << (y & 63), 64),
    "lxor": lambda x, y: signed(x ^ y, 64),
    "dadd": lambda x, y: x + y,
    "dsub": lambda x, y: x - y,
    "dmul": lambda x, y: x * y,
    "iaload": load,
}


class Method:
    def __init__(self, metadata, rows, *, max_steps=256):
        self.max_steps = max_steps
        self.code = {}
        for line in rows:
            pc = line["offset"]
            assert line["reachable"] and line["stack_before"] is not None
            assert line["stack_after"] is not None and pc not in self.code
            self.code[pc] = (pc + line["byte_length"], *decode(line["text"]))
        self.handlers = metadata["exception_table"]
        self.visited = set()
        self.caught = 0

    def __call__(self, a, b, second="l1"):
        pc = 0
        state = {"l0": a, second: b}
        for _ in range(self.max_steps):
            self.visited.add(pc)
            nxt, op, dest, x, *more = self.code[pc]
            if op == "return":
                return state[x]
            if op == "goto":
                nxt = x
            elif op == "switch":
                table = more[0]
                nxt = table.get(state[x], table[None])
            elif op in ("if_icmple", "if_icmpge"):
                y, yes, no = more
                taken = state[x] <= state[y] if op == "if_icmple" else state[x] >= state[y]
                nxt = yes if taken else no
            elif op == "iastore":
                index, value = map(state.__getitem__, more)
                assert 0 <= index < len(state[x])
                state[x][index] = value
            elif op == "move":
                state[dest] = state[x] if isinstance(x, str) else x
            elif op == "iinc":
                state[dest] = signed(state[x] + more[0])
            elif op == "idiv" and state[more[0]] == 0:
                handler = next(h for h in self.handlers if h["start_offset"] <= pc < h["end_offset"]
                               and h["catch_type"]["value"] == "java/lang/ArithmeticException")
                nxt = handler["handler_offset"]
                state = {k: v for k, v in state.items() if k.startswith("l")}
                state["s0"] = "ArithmeticException"
                self.caught += 1
            else:
                state[dest] = OPERATIONS[op](state[x], state[more[0]])
            pc = nxt
        raise RuntimeError("LocalPaths exceeded the per-call step bound")


def compare(java, directory, methods):
    assert __debug__ and len(methods) == 8
    data = list(pairs())
    request = struct.pack(">I", len(data)) + b"".join(struct.pack(">ii", *row) for row in data)
    oracle = subprocess.check_output(
        [java, "-Xverify:all", "-cp", directory, "Oracle"],
        input=request, timeout=60)
    assert len(oracle) == len(data) * OUTPUT.size
    for index, (x, y) in enumerate(data):
        array = [x, y]
        actual = OUTPUT.pack(
            methods["choose"](x, y), methods["run"](x, y), methods["dense"](x, y),
            methods["sparse"](x, y), methods["guarded"](x, y),
            methods["pair"](signed((x << 32) ^ y, 64), y, "l2"),
            methods["fraction"](x / 16.0, y / 32.0, "l2"),
            methods["array"](array, x), *array)
        expected = oracle[index * OUTPUT.size:(index + 1) * OUTPUT.size]
        assert actual == expected, (x, y, actual.hex(), expected.hex())
    assert all(m.visited == m.code.keys() for m in methods.values())
    assert methods["guarded"].caught == sum(y == 0 for _, y in data)
    return {"pairs": len(data), "methods": len(methods),
            "returns": len(methods) * len(data), "array_states": len(data),
            "division_handlers": methods["guarded"].caught,
            "distinct_rows": sum(len(m.visited) for m in methods.values()),
            "differences": 0}
