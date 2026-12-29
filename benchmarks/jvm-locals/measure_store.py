"""Measure JVM snapshot preparation, method publication and replay separately.

Use CPython on Windows or Linux with GNU time. Compile locally generated
classes once. Reverse the members into a second jar with the same children,
so that a new plan reuses the verified snapshots and method packs.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from jdk_corpus import HERE, SUFFIX, check_rows, decode, digest, hash_json, run, write_jar

if not __debug__:
    raise SystemExit("Assertions must be enabled")


if os.name == "nt":
    import ctypes

    class Memory(ctypes.Structure):
        # PROCESS_MEMORY_COUNTERS, without extensions.
        _fields_ = [("size", ctypes.c_uint32), ("faults", ctypes.c_uint32),
                    ("peak", ctypes.c_size_t), ("other", ctypes.c_size_t * 7)]

    def timed_process(cmd, usage, timeout=120):
        start = perf_counter_ns()
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                data, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
            elapsed = (perf_counter_ns() - start) / 1e6
            if proc.returncode:
                raise RuntimeError(f"{cmd[1]} exit {proc.returncode} {err[:360]!r}")
            handle = ctypes.c_void_p(int(proc._handle))
            times = [ctypes.c_uint64() for _ in range(4)]
            if not ctypes.windll.kernel32.GetProcessTimes(handle, *map(ctypes.byref, times)):
                raise ctypes.WinError()
            memory = Memory()
            memory.size = ctypes.sizeof(memory)
            if not ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.size):
                raise ctypes.WinError()
            assert memory.peak
            return data, {"ms": elapsed, "cpu_ms": (times[2].value + times[3].value) / 1e4,
                          "rss_kib": memory.peak // 1024}

    def host():
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        return {"platform": platform.platform(), "cpu": cpu, "logical_cpus": os.cpu_count()}
else:
    sys.path.insert(0, str(HERE.parent / "macho-runtime"))
    from measure_package import host, timed_process


def build(root, jdk, classes, methods):
    names = [f"Stage{i:04}" for i in range(classes)]
    source = root / "Input.java"
    with source.open("w", encoding="ascii", newline="\n") as out:
        for i, name in enumerate(names):
            out.write("final class " + name + " {\n")
            # javac also emits a default constructor for each class.
            for m in range(methods - 1):
                out.write(f"static int m{m}(int x) {{ return x + {i + m + 1}; }}\n")
            out.write("}\n")
    run(jdk / ("javac" + SUFFIX), "--release", "17", "-g:none", "-d", root, source)
    members = [(n + ".class", (root / (n + ".class")).read_bytes()) for n in names]
    jars = [root / (n + ".jar") for n in ("new", "shared")]
    write_jar(jars[0], members)
    write_jar(jars[1], reversed(members))
    assert digest(jars[0]) != digest(jars[1])
    expected = Counter((digest(root / n), i) for n, _ in members for i in range(methods))
    return jars, expected


def trial(root, exe, jars, expected, workers):
    store = root / "store"
    stats, checks = {}, {}
    pins = None

    def call(label, *args, pages=False):
        data, cost = timed_process([exe, *args, "--store", store], root / "rss", timeout=600)
        stats[label] = {**cost, "stdout_bytes": len(data)}
        return decode(data, args[1], args[2]) if pages else json.loads(data)

    for jar in jars:
        tag = jar.stem + "_"
        key = call(tag + "import", "import", jar)["binary_id"]
        assert key == digest(jar)
        plan = call(tag + "prepare", "jvm-sweep-prepare", key)
        assert plan["method_count"] == plan["pending"] == len(expected)
        sweep = plan["sweep_id"]
        command = ["jvm-sweep-run", key, sweep, "--all", "--workers", str(workers), "--result-pages"]
        progress, rows = call(tag + "sweep", *command, pages=True)
        assert progress["processed_this_call"] == len(expected)
        summary = check_rows(progress, rows)
        assert summary["counts"]["complete"] == len(expected)
        actual = {(r["class_binary_id"], r["method_index"]): r["result"] for r in rows}
        assert len(rows) == len(actual) and Counter(actual.keys()) == expected
        assert all(r["artifact_id"] and r["diagnostic"] is None for r in actual.values())
        if pins is not None:
            assert pins == actual
        pins = actual
        replay = call(tag + "reprepare", "jvm-sweep-prepare", key)
        assert replay["sweep_id"] == sweep and replay["pending"] == 0
        resumed, again = call(tag + "resume", *command, pages=True)
        assert resumed["processed_this_call"] == 0 and again == rows
        checks[jar.stem] = summary
    assert checks["new"]["sweep_id"] != checks["shared"]["sweep_id"]
    checks["pins_sha256"] = hash_json(sorted(pins.items()))
    sizes = [f.stat().st_size for f in store.rglob("*") if f.is_file()]
    return {"timings": stats, "files": len(sizes), "store_bytes": sum(sizes)}, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "exe", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    parser.add_argument("--before", type=lambda v: Path(v).resolve())
    parser.add_argument("--repetitions", type=int, default=8)
    parser.add_argument("--classes", type=int, default=32)
    parser.add_argument("--methods", type=int, default=4)
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=4)
    args = parser.parse_args()
    if not (2 <= args.classes <= 1024 and 1 <= args.methods <= 256 and args.repetitions >= 1):
        parser.error("use 2..1024 classes, 1..256 methods and a positive repetition count")
    modes = {"after": args.exe}
    if args.before:
        if args.repetitions % 2:
            parser.error("use an even sample count for comparison")
        modes = {"before": args.before, **modes}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        jars, expected = build(root, args.jdk_bin, args.classes, args.methods)
        report = {"host": host(), "classes": args.classes, "methods_per_class": args.methods,
                  "workers": args.workers, "repetitions": args.repetitions,
                  "javac": run(args.jdk_bin / ("javac" + SUFFIX), "-version").strip(),
                  "source_sha256": digest(root / "Input.java"),
                  "jars": {p.name: digest(p) for p in jars},
                  "executables": {name: digest(exe) for name, exe in modes.items()},
                  "records": [], "medians": {}}
        for i in range(args.repetitions):
            for name in (reversed(modes) if i % 2 else modes):
                with TemporaryDirectory(dir=root) as private:
                    stats, checks = trial(Path(private), modes[name], jars, expected, args.workers)
                assert report.setdefault("checked", checks) == checks
                report["records"].append({"version": name, "pair": i, **stats})
                print(name, i, *(round(t["ms"], 1) for t in stats["timings"].values()), flush=True)
        for name in modes:
            samples = [r["timings"] for r in report["records"] if r["version"] == name]
            report["medians"][name] = {
                phase: {k: median(s[phase][k] for s in samples) for k in fields}
                for phase, fields in samples[0].items()
            }
        with args.report.open("x", encoding="utf8") as out:
            json.dump(report, out, indent=2, sort_keys=True)
            out.write("\n")


if __name__ == "__main__":
    main()
