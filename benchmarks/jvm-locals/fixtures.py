"""Build all Java inputs locally. No downloaded classes or runtime libraries."""
from hashlib import sha256
from pathlib import Path
import os
import re
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
SUFFIX = ".exe" if os.name == "nt" else ""
SOURCES = ("LocalProbe", "LocalPaths", "LocalForms", "Oracle")


def digest(path):
    value = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=60,
                          text=True, encoding="utf8", **kwargs).stdout


def source_builds(root, jdk):
    root.mkdir()
    builds = {}
    for release in ("8", "17"):
        for debug in (False, True):
            name = "java" + release + ("-debug" if debug else "-plain")
            out = root / name
            out.mkdir()
            flags = ["--release", release, "-g" if debug else "-g:none", "-encoding", "UTF-8"]
            run(jdk / ("javac" + SUFFIX), *flags, "-d", out,
                *(HERE / (s + ".java") for s in SOURCES))
            builds[name] = (out, flags)
    return builds


def local_errors(root, plain, java):
    # Affect exactly one slot operation, or both corresponding operands
    # in the pair test. No offset, instruction size or max_locals changes.
    mutations = [
        ("control", 1, "1a04603c1bac", "1a04603c1bac"),
        ("unassigned", 1, "1a04603c1bac", "1a0460571bac"),
        ("wrong-kind", 2, "033c1bac", "033c1aac"),
        ("high-word", 3, "053d1e1c8561ad", "053c1e1b8561ad"),
    ]
    raw = (plain / "LocalProbe.class").read_bytes()
    for name, index, before, after in mutations:
        old, new = bytes.fromhex(before), bytes.fromhex(after)
        assert raw.count(old) == 1 and len(old) == len(new)
        member = root / name / "LocalProbe.class"
        member.parent.mkdir()
        member.write_bytes(raw.replace(old, new))
        # LocalProbe.main is empty. Only these known source-derived files
        # are ever passed to the validating Java process.
        proc = subprocess.run([java, "-Xverify:all", "-cp", member.parent, "LocalProbe"],
                              capture_output=True, timeout=20)
        valid = name == "control"
        assert (proc.returncode == 0) == valid
        if not valid:
            # The launcher can localize its prefix using a Windows code page.
            # Match the precise exception class without decoding that prefix.
            assert b"java.lang.VerifyError" in proc.stderr, proc.stderr[:512]
        yield name, member, index, {"java_accepts": valid, "byte_offset": raw.index(old),
                                    "original": before, "variant": after}


def disassembly(javap, path):
    # Method order and instruction PCs come from the JDK. Switch labels
    # also contain a colon but their destinations are numeric.
    listing = run(javap, "-p", "-c", "-s", path)
    methods = []
    for line in listing.splitlines():
        if match := re.fullmatch(r"\s*descriptor: (\(.*)", line):
            methods.append((match[1], []))
        elif match := re.fullmatch(r"\s*(\d+):\s+([a-z][a-z_0-9]*)(?:\s+.*)?", line):
            methods[-1][1].append((int(match[1]), match[2]))
    assert methods
    return methods


def write_jar(path, members):
    with zipfile.ZipFile(path, "x", zipfile.ZIP_DEFLATED) as jar:
        for name, data in members:
            entry = zipfile.ZipInfo(name, (2026, 12, 27, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            jar.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)


def archive(root, builds):
    members = [("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n")]
    for prefix, build in (("", "java8-plain"), ("META-INF/versions/17/", "java17-debug")):
        for cls in SOURCES[:3]:
            name = cls + ".class"
            members.append((prefix + name, (builds[build][0] / name).read_bytes()))
    path = root / "local-paths.jar"
    write_jar(path, members)
    return path


def gui_inputs(jdk, root):
    """Also build paging, JMOD-header and damaged-class samples for the GUI tests."""
    builds = source_builds(root, jdk)
    archive(root, builds)
    plain = builds["java17-plain"][0]
    list(local_errors(root, plain, jdk / ("java" + SUFFIX)))
    cls = (plain / "LocalPaths.class").read_bytes()
    write_jar(root / "mixed.zip", [("bad/Truncated.class", cls[:14])]
              + [(f"part{i}/LocalPaths.class", cls) for i in range(25)])
    write_jar(root / "single.zip", [("classes/LocalPaths.class", cls)])
    (root / "single.jmod").write_bytes(b"JM\x01\x00" + (root / "single.zip").read_bytes())
    # Separate source for pagination, so the behavioral corpus stays fixed.
    java = root / "Page.java"
    java.write_text("class Page {\nstatic int first(int x) {\n"
                    + "".join(f"x += {i};\n" for i in range(1, 60))
                    + "return x;\n}\n"
                    + "".join(f"static int p{i}() {{ return {i}; }}\n" for i in range(30))
                    + "}\n", encoding="utf8")
    run(jdk / ("javac" + SUFFIX), "--release", "17", "-g:none", "-d", root, java)


if __name__ == "__main__":
    import argparse
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=gui_inputs.__doc__)
    parser.add_argument("jdk_bin", type=Path)
    parser.add_argument("new_directory", type=Path)
    args = parser.parse_args()
    gui_inputs(args.jdk_bin.resolve(), args.new_directory.resolve())
