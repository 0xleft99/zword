#!/usr/bin/env python3
"""Compile local JNI fixtures with a JDK, SDK, Clang and LLD. Linux host."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import zipfile
import zlib

from build import sha256

TARGETS = {
    "arm64-v8a": ("aarch64-linux-android28", []),
    "armeabi-v7a": ("armv7a-linux-androideabi28", ["-mthumb"]),
    "x86": ("i686-linux-android28", []),
    "x86_64": ("x86_64-linux-android28", []),
}


def run(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, timeout=90,
                          text=True, encoding="utf-8").stdout


def damaged(data):
    """Change only the ()V prototype's shorty and renew the container digests."""
    data = bytearray(data)
    _, strings = struct.unpack_from("<II", data, 56)
    _, protos = struct.unpack_from("<II", data, 72)
    count, methods = struct.unpack_from("<II", data, 88)
    for i in range(count):
        _, proto, name = struct.unpack_from("<HHI", data, methods + 8 * i)
        offset, = struct.unpack_from("<I", data, strings + name * 4)
        if data[offset:offset + 10] == b"\x08<clinit>\0":
            struct.pack_into("<I", data, protos + proto * 12, name)
            data[12:32] = hashlib.sha1(data[32:]).digest()
            struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
            return bytes(data)
    raise ValueError("no initializer in this fixture")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("d8", type=Path, help="SDK lib/d8.jar")
    parser.add_argument("base", type=Path, help="AAPT2 resource-only APK")
    parser.add_argument("out", type=Path)
    parser.add_argument("--lld", type=Path, help="path to ld.lld")
    parser.add_argument("--second", type=Path, help="an optional second DEX from the test corpus")
    args = parser.parse_args()
    src = Path(__file__).parent
    out = args.out.resolve()
    out.mkdir(parents=True)
    run("javac", "--release", 8, "-h", out, "-d", out, src / "JniProbe.java")
    d8 = ("java", "-cp", args.d8, "com.android.tools.r8.D8")
    run(*d8, "--min-api", 28, "--release", "--output", out, out / "zword/fixture/JniProbe.class")
    dex = (out / "classes.dex").read_bytes()
    recorded = {
        "javac": run("javac", "-version").strip(), "d8": run(*d8, "--version").strip(),
        "clang": run("clang", "--version").splitlines()[0],
        "readelf": run("readelf", "--version").splitlines()[0],
        "ld": run(args.lld or "ld.lld", "--version").strip(),
        "hashes": {p.name: sha256(p) for p in [
            src / "JniProbe.java", src / "JniProbe.c", out / "classes.dex",
            out / "zword_fixture_JniProbe.h", args.base,
        ]},
    }

    def build(abi, ambiguous=False):
        triple, options = TARGETS[abi]
        library = out / ("ambiguous.so" if ambiguous else f"{abi}.so")
        run("clang", "--target=" + triple, *options, "-fuse-ld=" + str(args.lld or "lld"),
            "-Oz", "-shared", "-fPIC", "-fvisibility=hidden", "-ffreestanding", "-nostdlib",
            "-Wl,-soname,libprobe.so", *(["-DWITH_AMBIGUOUS_SHORT"] if ambiguous else []),
            "-o", library, src / "JniProbe.c")
        recorded["hashes"][library.name] = sha256(library)
        (out / (library.name + ".txt")).write_text(run("readelf", "-W", "--dyn-syms", library),
                                                    encoding="utf-8")
        return library.read_bytes()

    libraries = {abi: build(abi) for abi in TARGETS}
    with zipfile.ZipFile(args.base) as base:
        resources = {path: base.read(path) for path in ("AndroidManifest.xml", "resources.arsc")}

    def apk(name, code, libs, second=None):
        path = out / (name + ".apk")
        members = dict(resources)
        members["classes.dex"] = code
        if second:
            members["classes2.dex"] = second.read_bytes()
        for abi, raw in libs.items():
            members["lib/" + abi + "/libprobe.so"] = raw
        with zipfile.ZipFile(path, "x") as archive:
            for member, raw in members.items():
                archive.writestr(zipfile.ZipInfo(member), raw, zipfile.ZIP_DEFLATED)
        recorded["hashes"][path.name] = sha256(path)

    apk("main", dex, libraries, args.second)
    apk("broken", damaged(dex), {"x86_64": libraries["x86_64"]})
    apk("ambiguous", dex, {"x86_64": build("x86_64", True)})
    apk("wrong-abi", dex, {"arm64-v8a": libraries["x86_64"]})
    (out / "manifest.json").write_text(json.dumps(recorded, indent=2) + "\n", encoding="utf-8")
    print(recorded["hashes"]["main.apk"])


if __name__ == "__main__":
    main()
