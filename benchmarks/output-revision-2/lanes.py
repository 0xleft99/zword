#!/usr/bin/env python3
"""Make deterministic A64 arithmetic observations. Executes only generated code."""
import argparse
import random
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

SAME = "min max minp maxp hadd rhadd hsub abd aba".split()
LONG = "addl subl addw subw abdl abal mull mlal mlsl".split()
SATURATE = ("sqxtn", "uqxtn", "sqxtun")
RECORD = struct.Struct("<II8x16s16s16s16sI12x")
TRIALS = 12


def instructions():
    for j, size in enumerate("bhs"):
        small = f"{8 >> j}{size}"
        large = f"{16 >> j}{size}"
        wide = f"{8 >> j}{'hsd'[j]}"
        for upper, fmt in (("", small), ("2", large)):
            for prefix in "su":
                for n, m in ((1, 2), (0, 2), (1, 0), (0, 0), (1, 1)):
                    for op in SAME:
                        yield f"{prefix}{op} v0.{fmt},v{n}.{fmt},v{m}.{fmt}"
                    for op in LONG:
                        left = wide if op.endswith("w") else fmt
                        yield f"{prefix}{op}{upper} v0.{wide},v{n}.{left},v{m}.{fmt}"
            for op in SATURATE:
                for n in (1, 0):
                    yield f"{op}{upper} v0.{fmt},v{n}.{wide}"
    for n, m in ((1, 2), (0, 2), (1, 0), (0, 0), (1, 1)):
        for upper, bits in (("", 64), ("2", 128)):
            for size, width, dst in (("h", 16, "4s"), ("s", 32, "2d")):
                fmt = f"{bits // width}{size}"
                for index in range(128 // width):
                    right = f"v{m}.{size}[{index}]"
                    for op in ("mul", "mla", "mls"):
                        yield f"{op} v0.{fmt},v{n}.{fmt},{right}"
                    for op in ("smull", "umull", "smlal", "umlal", "smlsl", "umlsl"):
                        yield f"{op}{upper} v0.{dst},v{n}.{fmt},{right}"
            for op in ("sdot", "udot"):
                left = f"{op} v0.{bits // 32}s,v{n}.{bits // 8}b"
                yield f"{left},v{m}.{bits // 8}b"
                for index in range(4):
                    yield f"{left},v{m}.4b[{index}]"
    for n, m in ((1, 2), (0, 2), (1, 0), (0, 0), (1, 1)):
        for j, size in enumerate("bhsd"):
            width = 8 << j
            for bits in (width, 64, 128) if width < 64 else (64, 128):
                def reg(r):
                    if bits == width:
                        return f"{size}{r}"
                    return f"v{r}.{bits // width}{size}"

                for op in ("sqadd", "uqadd", "sqsub", "uqsub"):
                    yield f"{op} {reg(0)},{reg(n)},{reg(m)}"
                if bits != width and width != 64:
                    for op in ("mla", "mls"):
                        yield f"{op} {reg(0)},{reg(n)},{reg(m)}"
                if width in (16, 32):
                    for op in ("sqdmulh", "sqrdmulh"):
                        yield f"{op} {reg(0)},{reg(n)},{reg(m)}"
                        for index in range(128 // width):
                            yield f"{op} {reg(0)},{reg(n)},v{m}.{size}[{index}]"
    for n in (0, 1):
        yield f"fcvtl v0.2d,v{n}.2s"
        yield f"fcvtl2 v0.2d,v{n}.4s"
    for op in ("orr", "bic"):
        for fmt in ("4h", "8h", "2s", "4s"):
            for shift in range(0, 16 if fmt.endswith("h") else 32, 8):
                for imm in (0, 1, 0x25, 0x80, 0xAA, 0xFF):
                    yield f"{op} v0.{fmt},#{imm},lsl #{shift}"
    for fmt in ("2s", "4s", "2d"):
        size = fmt[-1]
        for n, m in ((1, 2), (0, 2), (1, 0), (0, 0), (1, 1)):
            for op in ("faddp fsub fdiv fmax fmin fmaxnm fminnm fcmeq fcmgt fcmge "
                       "facgt facge fmls fmaxp fminp fmaxnmp fminnmp").split():
                yield f"{op} v0.{fmt},v{n}.{fmt},v{m}.{fmt}"
            for op in ("fmla", "fmls", "fmul"):
                for index in range(4 if size == "s" else 2):
                    yield f"{op} v0.{fmt},v{n}.{fmt},v{m}.{size}[{index}]"
        for n in (0, 1):
            for op in ("fcmeq", "fcmgt", "fcmge", "fcmlt", "fcmle"):
                yield f"{op} v0.{fmt},v{n}.{fmt},#0.0"
            for op in ("fsqrt fabs fcvtas fcvtau fcvtnu fcvtms fcvtmu fcvtps fcvtpu "
                       "frintn frinta frintp frintm frintz frinti frintx").split():
                yield f"{op} v0.{fmt},v{n}.{fmt}"
        for exp in range(-3, 5):
            for sign in (-1, 1):
                for mantissa in range(16, 32):
                    value = sign * (mantissa / 16) * 2 ** exp
                    yield f"fmov v0.{fmt},#{value}"
    for size in ("s", "d"):
        for n, m in ((1, 2), (0, 2), (1, 0), (0, 0), (1, 1)):
            yield f"fnmul {size}0,{size}{n},{size}{m}"
            for op in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
                yield f"{op} {size}0,{size}{n},{size}{m},{size}0"
            for op in ("fmla", "fmls", "fmul"):
                for index in range(4 if size == "s" else 2):
                    yield f"{op} {size}0,{size}{n},v{m}.{size}[{index}]"
    for n in (1, 0):
        yield f"addp d0,v{n}.2d"
        yield f"faddp s0,v{n}.2s"
        yield f"faddp d0,v{n}.2d"

    yield from integer_shifts()
    yield from half_vectors()


def half_vectors():
    for fmt in ("4h", "8h"):
        for n, m in ((1, 2), (0, 2), (1, 0), (0, 0), (1, 1)):
            for op in ("fadd fsub fmul fdiv fmla fmls fmax fmin fmaxnm fminnm "
                       "faddp fmaxp fminp fmaxnmp fminnmp fcmeq fcmgt fcmge facgt facge fabd").split():
                yield f"{op} v0.{fmt},v{n}.{fmt},v{m}.{fmt}"
            for op in ("fmla", "fmls", "fmul"):
                for index in range(8):
                    yield f"{op} v0.{fmt},v{n}.{fmt},v{m}.h[{index}]"
        for n in (0, 1):
            for op in ("fcmeq", "fcmgt", "fcmge", "fcmlt", "fcmle"):
                yield f"{op} v0.{fmt},v{n}.{fmt},#0.0"
            for op in ("fabs", "fneg", "fsqrt"):
                yield f"{op} v0.{fmt},v{n}.{fmt}"
            suffix = "2" if fmt == "8h" else ""
            yield f"fcvtn{suffix} v0.{fmt},v{n}.4s"
            yield f"fcvtl{suffix} v0.4s,v{n}.{fmt}"


def half_inputs(op, i, rng):
    if i >= 6:
        return [rng.getrandbits(128).to_bytes(16, "little") for _ in range(3)]
    if op.startswith("fcvtn"):
        values = [
            (0, 0x80000000, 0x7f800000, 0xff800000),
            (0x7ff00000, 0x7f800001, 0xff900011, 0xffefffff),
            (0x33000000, 0x33000001, 0x387fffff, 0x38800000),
            (0x477fe000, 0x477fefff, 0x477ff000, 0x47800000),
            (0x3f801000, 0x3f803000, 0xbf803001, 1),
            (0x3f800000, 0x33800000, 0x38000000, 0x807fffff),
        ][i]
        return [struct.pack("<4I", *values[j:], *values[:j]) for j in range(3)]
    values = [
        (0, 0x8000, 0x7c00, 0xfc00, 0x7c01, 0xfe02, 0x7e11, 0xfc03),
        (0x7bff, 0x0400, 0x03ff, 1, 0x8001, 0xfbff, 0x8400, 0x83ff),
        (0x3c00, 0x3c01, 0x1000, 0x1400, 0xbc00, 0x3555, 0x3bff, 0x8000),
        (0x7c00, 0, 0x8000, 0xfc00, 0x7e00, 0x7c00, 0x7c00, 0x7c00),
        (0x7e05, 0x3c00, 0x7c00, 0, 0xbc00, 0x7e01, 0x4000, 0xffff),
        (0x3555, 0x3bff, 0x3c01, 0x3c00, 0x8400, 0x8000, 0x4000, 0x7bff),
    ][i]
    return [struct.pack("<8H", *values[j:], *values[:j]) for j in range(3)]


def integer_shifts():
    # All legal shift counts and both lower and upper destinations. The
    # second set also lets source and destination name the same register.
    for j, letter in enumerate("bhs"):
        bits = 8 << j
        wide = "hsd"[j]
        for n in (1, 0):
            for suffix, dst, src in [
                    ("", f"v0.{64//bits}{letter}", f"v{n}.{64//bits}{wide}"),
                    ("2", f"v0.{128//bits}{letter}", f"v{n}.{64//bits}{wide}"),
                    ("", f"{letter}0", f"{wide}{n}")]:
                narrow = ["sqshrn", "uqshrn", "sqshrun", "sqrshrn", "uqrshrn", "sqrshrun"]
                if dst.startswith("v"):
                    narrow.append("rshrn")
                for op in narrow:
                    for amount in range(1, bits+1):
                        yield f"{op}{suffix} {dst},{src},#{amount}"
                if dst.startswith("v"):
                    for op in ("addhn", "subhn", "raddhn", "rsubhn"):
                        for m in (0, 1, 2):
                            yield f"{op}{suffix} {dst},{src},v{m}.{64//bits}{wide}"

    for j, letter in enumerate("bhsd"):
        bits = 8 << j
        forms = [f"v{{}}.{128//bits}{letter}", f"{letter}{{}}"]
        if bits < 64:
            forms.append(f"v{{}}.{64//bits}{letter}")
        for fmt in forms:
            vector_or_d = fmt.startswith("v") or bits == 64
            for n in (1, 0):
                dst, src = fmt.format(0), fmt.format(n)
                for op in ("sqshl", "uqshl", "sqshlu"):
                    for shift in (0, 1, bits//2, bits-1):
                        yield f"{op} {dst},{src},#{shift}"
                if vector_or_d:
                    for op in ("srshr", "urshr", "srsra", "ursra"):
                        for shift in (1, bits//2, bits-1, bits):
                            yield f"{op} {dst},{src},#{shift}"
                for m in (2, 0, 1):
                    variable = ["sqshl", "uqshl", "sqrshl", "uqrshl"]
                    if vector_or_d:
                        variable.extend(("srshl", "urshl"))
                    for op in variable:
                        yield f"{op} {dst},{src},{fmt.format(m)}"


def vectors(op, i, rng):
    if op.startswith("f") and (".4h" in op or ".8h" in op):
        return half_inputs(op, i, rng)
    if op.startswith("f"):
        # Exact finite cases isolate operand/lane selection and compare the
        # previous sticky flags without assuming software FP exceptions.
        double = (".2d" in op or " d0" in op) and not op.startswith("fcvtl")
        form = "<2d" if double else "<4f"

        if op.startswith(("fcvt", "frint")):
            if i < 4:
                fixtures = (
                    (-0.0, 0.0, 0.5, -0.5),
                    (-1.5, 2.5, 3.5, -4.5),
                    (float("inf"), -float("inf"), -0.1, float("nan")),
                    (2.0**64, -(2.0**63), 2.0**32, -(2.0**31)),
                )[i]
                return [struct.pack(form, *(fixtures[j:j+2] if double else fixtures))
                        for j in (0, 1, 2)]
            if i in (4, 5):
                # Signaling NaN, quiet NaN and the least subnormal.
                values = ((0x7FF0000000000123, 1, 0xFFF8000076543210, 0x8000000000000001)
                          if double else (0x7F801234, 1, 0xFFC01234, 0x80000001))
                if double:
                    return [struct.pack("<2Q", *values[(i-4)*2:(i-3)*2])] * 3
                return [struct.pack("<4I", *values)] * 3

        def value():
            if op.startswith("fdiv"):
                return rng.choice([-8.0, -2.0, -0.25, 0.5, 4.0, 16.0])
            if i == 0:
                return rng.choice([-0.0, 0.0])
            x = rng.randrange(-1000, 1001) / 8
            return x * x if op.startswith("fsqrt") else x

        return [struct.pack(form, *(value() for _ in range(2 if double else 4)))
                for _ in range(3)]
    if i == 4 and op.startswith(("sq", "uq")):
        # The unique overflowing signed doubling product is min * min.
        size = op.split()[1].split(",")[0]
        lane = size[-1] if size.startswith("v") else size[0]
        width = 1 << "bhsd".index(lane)
        minimum = (bytes(width - 1) + bytes([128])) * (16 // width)
        return [minimum] * 3
    sample = bytes.fromhex("00017ffe8000ff80ff7f000080ffffff")
    zero = bytes(16)
    full = b"\xff" * 16
    if i < 4:
        return [(zero, zero, full), (full, sample, sample[::-1]),
                (sample, full, zero), (sample, zero, sample)][i]
    return [rng.getrandbits(128).to_bytes(16, "little") for _ in range(3)]


def make(root, ops, trials=TRIALS):
    rng = random.Random(773)
    lines = [""".text
.global _start
_start:
    adrp x12, table
    add x12,x12,:lo12:table"""]
    with (root / "input.bin").open("wb") as out:
        for op in ops:
            for i in range(trials):
                flags = (0, 1, 1 << 27, (1 << 27) | 1)[i % 4]
                out.write(RECORD.pack(0, flags, *vectors(op, i, rng), bytes(16), 0))
            lines.append(f"""
    mov w13, #{trials}
1:
    ldr w11,[x12,#4]
    msr fpsr,x11
    ldp q0,q1,[x12,#16]
    ldr q2,[x12,#48]
    adr x9,2f
    ldr w10,[x9]
    str w10,[x12]
2:
    {op}
    str q0,[x12,#64]
    mrs x11,fpsr
    str w11,[x12,#80]
    add x12,x12,#{RECORD.size}
    subs w13,w13,#1
    b.ne 1b""")
    lines.append("""
    adrp x1,table
    add x1,x1,:lo12:table
3:
    mov x0,#1
    sub x2,x12,x1
    mov x8,#64
    svc #0
    cmp x0,#0
    b.le 4f
    add x1,x1,x0
    cmp x1,x12
    b.lo 3b
    mov x0,#0
    b 5f
4:
    mov x0,#1
5:
    mov x8,#93
    svc #0
.data
.balign 16
table:
    .incbin "input.bin"
""")
    (root / "lanes.S").write_text("\n".join(lines), encoding="ascii")


def rust_lld():
    version = subprocess.check_output(["rustc", "-vV"], text=True)
    host = next(line.split()[1] for line in version.splitlines() if line.startswith("host:"))
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    return Path(sysroot) / "lib" / "rustlib" / host / "bin" / "rust-lld"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qemu", default=shutil.which("qemu-aarch64") or "qemu-aarch64-static")
    ap.add_argument("--clang", default="clang")
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--half-stress", action="store_true",
                    help="run 512 trials of each FP16 encoding only")
    args = ap.parse_args()
    ops = list(half_vectors() if args.half_stress else instructions())
    trials = 512 if args.half_stress else TRIALS
    with tempfile.TemporaryDirectory(prefix="lanes-") as work:
        make(Path(work), ops, trials)
        subprocess.run([args.clang, "--target=aarch64-linux-gnu", "-march=armv8.2-a+dotprod+fp16",
                        "-c", "lanes.S", "-o", "lanes.o"],
                       cwd=work, check=True)
        subprocess.run([rust_lld(), "-flavor", "gnu", "-m", "aarch64elf", "-static", "-o",
                        "lanes", "lanes.o"], cwd=work, check=True)
        data = subprocess.check_output([args.qemu, "./lanes"], cwd=work, timeout=60)
    expected = len(ops) * trials
    if len(data) != RECORD.size * expected:
        raise ValueError("short observation file")
    unique = {row[0] for row in RECORD.iter_unpack(data)}
    if len(unique) != len(ops) or 0 in unique:
        raise ValueError("missing or duplicate encoding")
    with args.output.open("xb") as stream:
        stream.write(data)
    print(f"{len(unique)} encodings, {expected} observations")


if __name__ == "__main__":
    main()
