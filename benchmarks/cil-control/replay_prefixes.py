"""Execute a small, explicit subset of rendered CIL expressions for PrefixCases."""
import csv
from operator import add, mul, sub
import re


def execute(programs, owner, name, arguments, implementor, fields):
    slots = {}
    for row in programs[owner, name]:
        text = row["text"].split(": ", 1)[1]
        if text.startswith("/*") and text.endswith("*/"):
            assert row["stack_before"] == row["stack_after"]
            continue
        if text == "return":
            return None
        if text.startswith("return "):
            return slots[text[7:]]
        if assign := re.fullmatch(r"(\w+\.Value) = (s\d+)", text):
            fields[assign[1]] = slots[assign[2]]
            continue
        match = re.fullmatch(r"(?:(s\d+) = )?cil\.([\w.]+)\((.*)\)", text)
        if not match:
            raise AssertionError(text)
        dest, op, raw = match.groups()
        args = raw.split(", ") if raw else []
        values = [slots[s] for s in args if re.fullmatch(r"s\d+", s)]
        if op.startswith("ldarg."):
            pos = int(re.fullmatch(r"arg\[(\d+)\]", raw)[1])
            value = arguments[pos]
        elif op.startswith("ldc.i4"):
            value = int(raw)
        elif op in ("mul", "add", "sub"):
            value = {"add": add, "sub": sub, "mul": mul}[op](*values)
        elif op == "constrained.call":
            assert args[0] == "M0" and args[1].startswith("IOperation.")
            target = args[1].split(".", 1)[1].split("<", 1)[0]
            value = execute(programs, implementor, target, values, implementor, fields)
        elif op == "volatile.stfld":
            assert args[0] == "PrefixCases.number"
            obj, data = values
            obj[args[0]] = data
            value = None
        elif op == "volatile.ldfld":
            value = values[0][args[0]]
        elif op == "volatile.stsfld":
            assert args[0] == "PrefixCases.total"
            fields[args[0]] = values[0]
            value = None
        elif op == "volatile.ldsfld":
            value = fields[args[0]]
        elif op == "readonly.ldelema":
            assert args[0] == "M0"
            array, index = values
            value = array[index]
        else:
            raise AssertionError(text)
        if dest is not None:
            assert value is not None
            slots[dest] = value
        else:
            assert value is None
    raise AssertionError("missing return")


def replay(programs, path):
    # Check the target of the compiler-generated delegate construction.
    # Its cache, allocation and JIT implementation are not simulated.
    pointers = [r for r in programs["PrefixCases", "Pointer"] if r["mnemonic"] == "ldftn"]
    assert len(pointers) == 1
    pointer = pointers[0]
    assert pointer["stack_after"] == pointer["stack_before"] + 1
    match = re.fullmatch(r"IL_[a-f0-9]+: s\d+ = cil\.constrained\.ldftn\(M0, IOperation\.(\w+)\)",
                         pointer["text"])
    assert match, pointer
    fields = {}
    count = 0
    with path.open(encoding="ascii", newline="") as csvfile:
        for index, row in enumerate(csv.reader(csvfile)):
            x, *expected = map(int, row)
            assert x == index - 128 and len(expected) == 11
            actual = []
            for name in ("Apply", "Pair", "Set", "Pointer"):
                for target in ("First", "Second"):
                    if name == "Pointer":
                        value = execute(programs, target, match[1], [x], target, fields)
                    else:
                        value = execute(programs, "PrefixCases", name, [x], target, fields)
                    if name == "Set":
                        assert value is None
                        value = fields.pop(target + ".Value")
                    actual.append(value)
            for name, params in (("ArrayAddress", [[x], 0]), ("Instance", [{}, x]), ("Global", [x])):
                actual.append(execute(programs, "PrefixCases", name, params, None, fields))
            assert actual == expected, (x, actual, expected)
            count += len(actual)
    assert count == 256 * 11
    return count
