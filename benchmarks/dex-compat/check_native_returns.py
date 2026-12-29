#!/usr/bin/env python3
"""Recompile the local JniProbe projections and compare them under QEMU user mode.

This test compiles code. Use only views produced on a trusted, locally built
JniProbe fixture. It is not a runner for arbitrary APKs or recovered programs.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from build_jni import TARGETS
from check_jni import headers, symbols

EMULATORS = {"armeabi-v7a": "arm", "arm64-v8a": "aarch64", "x86": "i386", "x86_64": "x86_64"}
TRIALS = 4096
TYPEDEFS = """
typedef unsigned char uint8_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef __UINTPTR_TYPE__ uintptr_t;
typedef int jint;
typedef long long jlong;
typedef void JNIEnv;
typedef void *jobject, *jclass, *jthrowable, *jstring, *jbyteArray, *jintArray, *jobjectArray;
static inline uint32_t __count_leading_zeros_32(uint32_t x) { return x ? __builtin_clz(x) : 32; }
"""


def run(*cmd):
    return subprocess.run(list(map(str, cmd)), check=True, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8", timeout=45).stdout


def file_body(elf, address, size):
    """Read function bytes only from a complete, executable PT_LOAD mapping."""
    data = elf.read_bytes()
    assert data[:4] == b"\x7fELF" and data[5] == 1 and size > 0
    wide = data[4] == 2
    phoff, = struct.unpack_from("<Q" if wide else "<I", data, 32 if wide else 28)
    stride, count = struct.unpack_from("<HH", data, 54 if wide else 42)
    for i in range(count):
        offset = phoff + i * stride
        if wide:
            tag, flags, base, va, _, length = struct.unpack_from("<IIQQQQ", data, offset)
        else:
            tag, base, va, _, length, _, flags = struct.unpack_from("<7I", data, offset)
        if tag == 1 and flags & 1 and va <= address <= va + length - size:
            pos = base + address - va
            assert pos + size <= len(data)
            return data[pos:pos + size]
    raise AssertionError("function is not fully file-backed")


def compile_views(directory, abi, views, prototypes, lld):
    driver = Path(__file__).parent
    target, options = TARGETS[abi]
    common = ["clang", "--target=" + target, *options, "-ffreestanding", "-fPIC",
              "-fvisibility=hidden", "-nostdlib", "-Werror", "-I", directory]
    sources = [TYPEDEFS]
    interface = [TYPEDEFS]
    assert len(views) == len(prototypes) == 9
    for symbol, prototype in prototypes.values():
        assert re.fullmatch(r"Java_zword_fixture_JniProbe_[A-Za-z_0-9]+", symbol)
        view = views[symbol]
        assert view["status"] in ("complete", "partial") and view["type_source"]["jni_signature"] == prototype
        ret, args = prototype.split(" ", 1)
        for prefix in ("", "projected_"):
            interface.append(f"{ret} {prefix}{symbol}{args};")
        body = [line["text"] for line in view["lines"]]
        assert len(body) == (2 if ret == "void" else 3) and body[-1] == "}"
        assert re.fullmatch(r"[\w* ,()]+\{", body[0]) and f" {symbol}(" in body[0]
        if len(body) == 3:
            assert re.fullmatch(r"    return [ \w()<>!*=^+&|\-]+;", body[1])
        sources.extend([body[0].replace(symbol, "projected_" + symbol), *body[1:]])
    (directory / "signatures.h").write_text("\n".join(interface) + "\n")
    recovered = directory / "views.c"
    recovered.write_text("\n".join(sources) + "\n")
    original = directory / "probe.o"
    projected = directory / "views.o"
    runner = directory / "compare.o"
    program = directory / "check"
    run(*common, "-Oz", "-c", driver / "JniProbe.c", "-o", original)
    run(*common, "-O2", "-c", recovered, "-o", projected)
    run(*common, "-O2", "-DTRIALS=" + str(TRIALS), "-c", driver / "jni_compare.c", "-o", runner)
    run(*common, "-fuse-ld=" + str(lld or "lld"), "-static", "-Wl,-e,_start",
        original, projected, runner, "-o", program)
    return program


def verify_bytes(program, base, abi, views):
    table = run("readelf", "-W", "-s", program)
    linked = {symbol: (int(address, 16), int(size)) for address, size, symbol in re.findall(
        r"\d+:\s+(\w+)\s+(\d+)\s+FUNC\s+\S+\s+\S+\s+\d+\s+(\S+)", table)}
    original = symbols(base, abi)
    library = base / (abi + ".so")
    digest = sha256(library.read_bytes()).hexdigest()
    mask = ~1 if abi == "armeabi-v7a" else ~0
    for symbol, view in views.items():
        left, length = original[symbol]
        right, size = linked[symbol]
        assert view["binary_id"] == digest
        assert int(view["address"], 16) == left & mask and length == size
        body = file_body(library, left & mask, length)
        assert file_body(program, right & mask, length) == body, (abi, symbol)
        assert ("projected_" + symbol) in linked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("views", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--qemu", type=Path, help="directory with qemu-arm, qemu-i386, etc.")
    parser.add_argument("--lld", type=Path)
    args = parser.parse_args()
    prototypes = headers(args.base)
    all_views = json.loads(args.views.read_bytes())
    assert set(all_views) == set(TARGETS)
    result = {"trials_per_function": TRIALS,
              "views_sha256": sha256(args.views.read_bytes()).hexdigest(),
              "apk_sha256": sha256((args.base / "main.apk").read_bytes()).hexdigest(),
              "clang": run("clang", "--version").splitlines()[0],
              "ld": run(args.lld or "ld.lld", "--version").strip(), "targets": {}}
    for abi, views in all_views.items():
        emulator = "qemu-" + EMULATORS[abi]
        if args.qemu:
            emulator = args.qemu / emulator
        with TemporaryDirectory() as temp:
            program = compile_views(Path(temp), abi, views, prototypes, args.lld)
            verify_bytes(program, args.base, abi, views)
            run(emulator, program)
            info = {"original_function_byte_matches": len(views), "value_functions": 8,
                    "returned_value_matches": 8 * TRIALS, "void_call_pairs_returned": TRIALS,
                    "emulator": run(emulator, "--version").splitlines()[0]}
            result["targets"][abi] = info
            print(abi, info)
    args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
