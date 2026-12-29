"""Check the small arithmetic corpus as data. No compiler, eval or dynamic loads.

The parser deliberately accepts just these straight-line examples with local
scalars, a fixed two-field struct and a conditional return. Unrecognized
syntax fails the check. This is not a C runtime or a claim of equivalence.
"""
from dataclasses import dataclass
from pathlib import Path
import json
import random
import re
from struct import pack, unpack

COUNT = 4096
SEED = 20261227
MODES = tuple(f"{cc}-O{opt}" for cc in ("gcc", "clang") for opt in "123sz")
INTEGER = ("mulr", "mulq", "sgn", "flip", "plus_d", "muls", "high", "prod",
           "sum", "narrow", "mix64")
U8, I16, U16 = "uint8_t", "int16_t", "uint16_t"
I32, U32, I64, U64 = "int32_t", "uint32_t", "int64_t", "uint64_t"
WIDTH = {U8: 8, I16: 16, U16: 16, I32: 32, U32: 32, I64: 64, U64: 64}
TYPES = set(WIDTH) | {"float", "double"}
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def cast(typ, x):
    if typ == "double":
        return float(x)
    if typ == "float":
        return f32(x)
    bits = WIDTH[typ]
    x = int(x) & ((1 << bits) - 1)
    if not typ.startswith("u") and x & (1 << (bits - 1)):
        x -= 1 << bits
    return x


def promote(typ):
    return I32 if typ in (U8, I16, U16) else typ


def common(a, b):
    order = [I32, U32, I64, U64, "float", "double"]
    return max(promote(a), promote(b), key=order.index)


@dataclass(frozen=True)
class Expr:
    typ: str
    op: str
    args: tuple

    def value(self, env):
        op, args = self.op, self.args
        if op == "constant":
            return args[0]
        if op == "variable":
            return env[args[0]]
        if op == "cast":
            return cast(self.typ, args[0].value(env))
        if op == "?":
            return cast(self.typ, args[1 if args[0].value(env) else 2].value(env))
        a, b = args
        typ = promote(a.typ) if op in ("<<", ">>") else common(a.typ, b.typ)
        rhs = promote(b.typ) if op in ("<<", ">>") else typ
        x, y = cast(typ, a.value(env)), cast(rhs, b.value(env))
        if op in ("<<", ">>") and not 0 <= y < WIDTH[typ]:
            raise ValueError("out-of-range shift")
        match op:
            case "+": v = x + y
            case "-": v = x - y
            case "*": v = x * y
            case "/" | "%" if typ in WIDTH:
                if not y or (typ in (I32, I64) and y == -1 and x == -(1 << (WIDTH[typ] - 1))):
                    raise ValueError("undefined division")
                # C truncates towards zero, unlike Python's signed // and %.
                q = abs(x) // abs(y)
                if (x < 0) != (y < 0):
                    q = -q
                v = q if op == "/" else x - q * y
            case "&": v = x & y
            case "^": v = x ^ y
            case "<<": v = x << y
            case ">>": v = x >> y
            case "==": v = x == y
            case "!=": v = x != y
            case ">=": v = x >= y
            case "<": v = x < y
            case "minss": v = x if x < y else y
            case _: raise ValueError(f"unsupported {typ} operation {op}")
        return cast(self.typ, v)


TOKENS = re.compile(r"0x[0-9a-fA-F]+|\d+\.\d+(?:e[+-]?\d+)?f?|\d+|[a-zA-Z_]\w*(?:->field_[08])?|>>|<<|==|!=|>=|\S")
PREC = {"^": 1, "&": 2, "==": 3, "!=": 3, ">=": 4, "<": 4, "<<": 5, ">>": 5,
        "+": 6, "-": 6, "*": 7, "/": 7, "%": 7}
UNARY = max(PREC.values()) + 1


class Function:
    def __init__(self, name, source):
        if len(source) > 4096:
            raise ValueError("unexpectedly long expression")
        # Only allow the known structure declaration. There is no memory
        # access here. Both fields live in a dictionary.
        if name in ("sgn", "flip"):
            source = re.sub(r"^struct s_[0-9a-f]+_\d+ \{\s+uint16_t field_0;\s+uint8_t pad_2\[6\];\s+"
                            r"uint64_t field_8;\s+\};\s*", "", source)
        source = re.sub(r"/\* 0x[0-9a-f]+ \*/", "", source)
        self.tokens = list(reversed(TOKENS.findall(source)))
        self.names = {}
        self.params = []
        self.result = self.take()
        if self.result not in TYPES:
            raise ValueError(self.result)
        self.take(name)
        self.take("(")
        while self.top() != ")":
            typ = self.take()
            if typ == "struct" and name in ("sgn", "flip"):
                if not re.fullmatch(r"s_[0-9a-f]+_\d+", self.take()):
                    raise ValueError("unexpected structure")
                self.take("*")
                self.take("rdx")
                self.names.update({"rdx->field_0": U16, "rdx->field_8": U64})
                self.params.append("rdx->field_0")
            else:
                if typ not in TYPES:
                    raise ValueError(typ)
                param = self.take()
                self.params.append(param)
                self.names[param] = typ
            if self.top() != ")":
                self.take(",")
        self.take(")")
        self.take("{")
        self.steps = []
        while self.top() != "}":
            op = self.take()
            if op == "if":
                self.take("(")
                cond = self.expr()
                self.take(")")
                block = self.top() == "{"
                if block:
                    self.take("{")
                if block and self.top() == "rdx->field_8" and self.top() in self.names:
                    field = self.take()
                    self.take("=")
                    self.steps.append((cond, field, self.expr()))
                    self.take(";")
                self.take("return")
                self.steps.append((cond, None, self.expr()))
                self.take(";")
                if block:
                    self.take("}")
            elif op == "return":
                self.steps.append((None, None, self.expr()))
                self.take(";")
            elif op == "__x86_divide_bits32__rax__rdx" and name == "prod":
                # The two-result operation remains explicit. Only parse
                # register inputs with a known-zero high word.
                self.take("(")
                self.take("rax")
                self.take("=")
                a = Expr(U32, "cast", (self.expr(),))
                self.take(",")
                self.take("rdx")
                self.take("=")
                self.take("0")
                self.take(",")
                self.take("src")
                self.take("=")
                b = Expr(U32, "cast", (self.expr(),))
                for operator in ("/", "%"):
                    self.take(",")
                    self.take("&")
                    var = self.take()
                    if var not in ("v1", "v2") or var not in self.names:
                        raise ValueError("unexpected division destination")
                    self.steps.append((None, var, Expr(U32, operator, (a, b))))
                self.take(")")
                self.take(";")
            else:
                if op in TYPES:
                    var = self.take()
                    self.names[var] = op
                    if self.top() == ";":
                        self.take(";")
                        continue
                    op = var
                if op not in self.names:
                    raise ValueError(op)
                self.take("=")
                self.steps.append((None, op, self.expr()))
                self.take(";")
        self.take("}")
        if self.tokens:
            raise ValueError("trailing tokens")

    def take(self, want=None):
        got = self.tokens.pop()
        if want is not None and got != want:
            raise ValueError(f"expected {want!r}, got {got!r}")
        return got

    def top(self):
        return self.tokens[-1]

    def expr(self, level=1):
        token = self.take()
        if token == "(":
            if self.top() in TYPES:
                typ = self.take()
                self.take(")")
                lhs = Expr(typ, "cast", (self.expr(UNARY),))
            else:
                lhs = self.expr()
                self.take(")")
        elif token == "zw_minss":
            self.take("(")
            self.take("mxcsr")
            self.take(",")
            x = self.expr()
            self.take(",")
            y = self.expr()
            self.take(")")
            lhs = Expr("float", "minss", (x, y))
        elif token[0].isdigit():
            if "." in token:
                typ = "float" if token.endswith("f") else "double"
                value = cast(typ, float(token.rstrip("f")))
            else:
                value = int(token, 0)
                if value <= 0x7fffffff:
                    typ = I32
                elif token.startswith("0x") and value <= MASK32:
                    typ = U32
                elif value < 1 << 63:
                    typ = I64
                elif token.startswith("0x") and value <= MASK64:
                    typ = U64
                else:
                    raise ValueError("unsupported integer literal")
            lhs = Expr(typ, "constant", (value,))
        else:
            lhs = Expr(self.names[token], "variable", (token,))
        while PREC.get(self.top(), 0) >= level:
            op = self.take()
            rhs = self.expr(PREC[op] + 1)
            typ = common(lhs.typ, rhs.typ)
            if op in ("<<", ">>"):
                typ = promote(lhs.typ)
            if op in ("==", "!=", ">=", "<"):
                typ = I32
            lhs = Expr(typ, op, (lhs, rhs))
        if level == 1 and self.top() == "?":
            self.take("?")
            yes = self.expr()
            self.take(":")
            no = self.expr()
            lhs = Expr(common(yes.typ, no.typ), "?", (lhs, yes, no))
        return lhs

    def __call__(self, *values):
        env = {p: cast(self.names[p], v) for p, v in zip(self.params, values, strict=True)}
        for cond, dest, expr in self.steps:
            if cond is not None and not cond.value(env):
                continue
            if dest is not None:
                env[dest] = cast(self.names[dest], expr.value(env))
            else:
                result = cast(self.result, expr.value(env))
                if "rdx->field_0" in env:
                    return result, env["rdx->field_8"], env["rdx->field_0"]
                return result
        raise ValueError("missing return")


def compare(row, args, got, expected, mode=None):
    row["tested"] += 1
    if got != expected:
        row["mismatches"] += 1
        diff = dict(args=args, actual=str(got), expected=str(expected))
        if mode is not None:
            diff.update(mode=mode)
        row.setdefault("first_difference", diff)


def integer_vectors():
    rng = random.Random(SEED + 2)
    edges = [(0x80000000, 0x80000001), (0x80000000, 1), (0xffffffff, 1),
             (0, 1), (1, 0xffffffff), (0x7fffffff, 2), (0x80000001, 2),
             (0xffffffff, 0x80000000), (0xfffffff9, 3), (7, 0xfffffffd)]
    for i in range(1024):
        a, b = edges[i] if i < len(edges) else (rng.getrandbits(32), rng.randint(1, MASK32))
        # INT_MIN / -1 traps, even if only the remainder is used.
        if (a, b) == (0x80000000, MASK32):
            b = 1
        x, y = cast(I32, a), cast(I32, b)
        signed_rem = (abs(x) % abs(y)) * (-1 if x < 0 else 1)
        c = rng.getrandbits(64)
        byte = a & 255
        short = (-1, -32768, 0, 32767)[i] if i < 4 else rng.randint(-32768, 32767)
        flag = i % 2
        data = [byte, flag, short]
        lhs, rhs = (short & MASK64), (byte << 7)
        quotient, rem = divmod(a, b)
        product = rem * 0x1f177d46
        yield {
            "mulr": ([a, b], product), "mulq": ([a, b], quotient * 0x1f177d46),
            "sgn": (data, (1, lhs if flag else rhs, short & 0xffff)),
            "flip": (data, (1, rhs if flag else lhs, short & 0xffff)),
            "plus_d": ([a, b], rem + 0xffeaca00),
            "muls": ([a, b], (signed_rem * 0x1f177d46) & MASK64),
            "high": ([a, b], (rem << 37) & MASK64),
            "prod": ([a, b], ((rem + 2) * (quotient + 0x10000)) & MASK64),
            "sum": ([a, b], (a * b + rem) & MASK64),
            "narrow": ([a, b], product & MASK32),
            "mix64": ([a, b, c], product ^ c),
        }


def compiled(text):
    checks, counts = {}, {name: {"tested": 0, "mismatches": 0} for name in INTEGER}
    vectors = list(integer_vectors())
    for mode in MODES:
        prefix = "integer-" + mode
        before = sum(r["mismatches"] for r in counts.values())
        for name in INTEGER:
            actual = Function(name, text[prefix + "-" + name])
            for case in vectors:
                args, expected = case[name]
                compare(counts[name], args, actual(*args), expected, mode)
        checks[prefix] = sum(r["mismatches"] for r in counts.values()) == before
    return checks, {"compiled-" + name: row for name, row in counts.items()}


def run(text, readable):
    names = ["mulr", "mulq", "sgn", "wide"]
    if "score" in text:
        names.append("score")
        if readable:
            names += ["scale", "discount"]
    actual = {name: Function(name, text[name]) for name in names}
    counts = {name: {"tested": 0, "mismatches": 0} for name in names}

    rng = random.Random(SEED)
    floats = random.Random(SEED + 1)
    edges = [(0x80000000, 0xffffffff), (0xffffffff, 1), (0, 1),
             (0xffffffff, 0x80000000), (0x7fffffff, 2), (1, 1)]
    for i in range(COUNT):
        a, b = edges[i] if i < len(edges) else (rng.getrandbits(32), rng.randint(1, MASK32))
        compare(counts["mulr"], [a, b], actual["mulr"](a, b), (a % b) * 0x1f177d46)
        compare(counts["mulq"], [a, b], actual["mulq"](a, b), (a // b) * 0x1f177d46)
        short = [-1, -32768, 0, 32767][i] if i < 4 else rng.randint(-32768, 32767)
        take = int(i < 4 or i % 2)
        compare(counts["sgn"], [a, take, short], actual["sgn"](a, take, short),
                (1, short & MASK64 if take else (a << 7) & MASK32, short & 0xffff))
        x = (a << 32) | b
        compare(counts["wide"], [x], actual["wide"](x), a)
        x = [-2147483648, -1, 0, 1, 715827880][i] if i < 5 else rng.randint(-715827880, 715827880)
        if "score" in actual:
            compare(counts["score"], [x], actual["score"](x & MASK32), 0 if x < 0 else 3 * x + 7)
        if "scale" in actual:
            hp = [0., -0., 320., 321., -1.][i] if i < 5 else floats.uniform(-1e5, 1e5)
            stage = i % 3
            v = f32(f32(f32(hp) * f32(0.45)) + 1.0)
            expected = f32(v * 27) if stage == 1 else min(v, 145.0)
            compare(counts["scale"], [hp, stage], pack("<f", actual["scale"](hp, stage)).hex(), pack("<f", expected).hex())
            price, tax = floats.uniform(-1e6, 1e6), floats.uniform(-2., 2.)
            compare(counts["discount"], [price, tax], pack("<d", actual["discount"](price, tax)).hex(),
                    pack("<d", (price + 13.0) * tax - 1.0).hex())
    return counts


if __name__ == "__main__":
    import sys
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf8"))
    for key in ("baseline", "candidate"):
        if key not in data:
            continue
        texts = {name: item["text"] for name, item in data[key]["outputs"].items()}
        results = run(texts, key == "candidate")
        if any(k.startswith("integer-") for k in texts):
            results.update(compiled(texts)[1])
        print(key, {k: (v["mismatches"], v["tested"]) for k, v in results.items()})
        if key == "candidate" and any(v["mismatches"] for v in results.values()):
            raise SystemExit(1)
