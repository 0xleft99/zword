#!/usr/bin/env python3
"""Build a fresh test corpus with the caller's Android SDK. No network access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import zipfile
import zlib


def run(*args):
    return subprocess.run(
        list(map(str, args)), capture_output=True, check=True, text=True, encoding="utf-8"
    ).stdout


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def large(tools, out):
    """64 classes with a constructor and 64 distinct arithmetic bodies each."""
    out.mkdir(parents=True)
    source = out / "Large.java"
    with source.open("x", encoding="utf-8", newline="\n") as file:
        for cls in range(64):
            file.write(f"final class Block{cls:02d} {{\n")
            for method in range(64):
                value = cls * 64 + method + 1
                file.write(f"  static int compute{method:02d}(int a, int b) {{ "
                           f"int v = (a * {value} + b) ^ (a >>> 7); "
                           f"return v < 0 ? b - v : v + {value}; }}\n")
            file.write("}\n")
    runner = Path(__file__).with_name("LargeOracle.java")
    run("javac", "--release", "8", "-d", out, source, runner)
    (out / "oracle.txt").write_text(run("java", "-cp", out, "LargeOracle"), encoding="utf-8", newline="\n")
    run("java", "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8",
        "--min-api", "28", "--release", "--output", out, *sorted(out.glob("Block*.class")))
    checksums = {p.name: sha256(p) for p in [source, runner, out / "classes.dex", out / "oracle.txt"]}
    (out / "manifest.json").write_text(json.dumps(checksums, indent=2) + "\n", encoding="utf-8")
    print(checksums)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="SDK build-tools directory, tested with 35.0.0")
    parser.add_argument("out", type=Path, help="new output directory")
    parser.add_argument("--large", action="store_true", help="build the separate timing fixture only")
    args = parser.parse_args()
    tools, out = args.tools.resolve(), args.out.resolve()
    if args.large:
        return large(tools, out)
    out.mkdir(parents=True)
    src = Path(__file__).resolve().parent
    classes = out / "classes"
    classes.mkdir()
    files = [src / "Probe.java", src / "Oracle.java"]
    run("javac", "--release", "8", "-d", classes, *files)
    (out / "oracle.txt").write_text(run("java", "-cp", classes, "Oracle"), encoding="utf-8")
    jar = tools / "lib/d8.jar"
    dump = tools / ("dexdump.exe" if os.name == "nt" else "dexdump")
    d8 = ["-cp", jar, "com.android.tools.r8.D8"]
    class_inputs = [classes / "Probe.class", classes / "Peer.class"]
    (out / "main.lst").write_text("Probe.class\n", encoding="ascii")
    manifest = {
        "host": platform.platform(),
        "sources": {file.name: sha256(file) for file in files},
        "javac": run("javac", "-version").strip(),
        "d8": run("java", *d8, "--version").strip(),
        "d8_jar": sha256(jar), "dexdump": sha256(dump), "samples": {},
    }
    for sample, api in [("035", 19), ("037", 24), ("038", 26), ("039", 28),
                        ("040", 28), ("041", 28), ("041-split", 19)]:
        dest = out / sample
        dest.mkdir()
        dex = dest / "classes.dex"
        flags = []
        if sample == "040":
            # A labeled format-compatibility probe, not a D8-produced 040.
            data = bytearray((out / "039/classes.dex").read_bytes())
            data[4:7] = b"040"
            data[12:32] = hashlib.sha1(data[32:]).digest()
            struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
            dex.write_bytes(data)
            flags.append("retagged 039 with a new signature and checksum")
        else:
            if sample.startswith("041"):
                flags.append("-Dcom.android.tools.r8.dexContainerExperiment=true")
            if sample == "041-split":
                options = ["--debug", "--main-dex-list", out / "main.lst"]
                inputs = [out / "035/classes.dex"]
            else:
                options, inputs = ["--release"], class_inputs
            run("java", *flags, *d8, "--min-api", api, *options, "--output", dest, *inputs)
            flags.extend(Path(arg).name for arg in options + inputs)
        data = dex.read_bytes()
        heads = []
        offset = 0
        while offset < len(data):
            magic = data[offset:offset + 8]
            size = struct.unpack_from("<I", data, offset + 32)[0]
            if magic != b"dex\n" + sample[:3].encode("ascii") + b"\0" or size < 112:
                raise RuntimeError(f"{sample} produced {magic!r} at {offset}, check D8 version")
            heads.append(offset)
            offset += size
        if offset != len(data) or len(heads) != (2 if sample.endswith("split") else 1):
            raise RuntimeError(f"unexpected DEX layout in {sample}")
        listing = run(dump, "-d", dex)
        (dest / "dump.txt").write_text(listing, encoding="utf-8")
        manifest["samples"][sample] = {
            "api": api, "mode": flags, "bytes": len(data), "sha256": sha256(dex), "heads": heads
        }
    # Two well-formed DEX members surround a damaged one. The source itself
    # is not a deployable Android app. APK search should retain both origins.
    with zipfile.ZipFile(out / "members.apk", "x") as apk:
        for member, sample in [("classes3.dex", "041-split"), ("classes2.dex", None),
                               ("classes.dex", "039")]:
            contents = (out / sample / "classes.dex").read_bytes() if sample else b"dex\n035\0"
            apk.writestr(zipfile.ZipInfo(member), contents, zipfile.ZIP_DEFLATED)
    manifest["apk"] = sha256(out / "members.apk")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest["samples"], indent=2))


if __name__ == "__main__":
    main()
