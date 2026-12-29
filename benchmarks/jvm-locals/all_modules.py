"""Open every JMOD in one local JDK 17, including zero-method modules."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
import traceback

from check_jdk_switches import read_tables
from full_sweep import HERE, SUFFIX, build_driver, digest, reference, run, sweep


def check(args):
    modules = args.jdk_bin.parent / "jmods"
    files = sorted(modules.glob("*.jmod"))
    if not files or not __debug__:
        raise ValueError("Use a JDK 17 installation and enable assertions")
    report = {"system": platform.platform(), "javac": run(args.jdk_bin / ("javac" + SUFFIX),
                                                        "-version").strip(),
              "rustc": run("rustc", "--version").strip(), "module_count": len(files),
              "exe_sha256": digest(args.exe), "rlib_sha256": digest(args.rlib),
              "drivers": {name: digest(HERE / name) for name in
                          ("JdkMethods.java", "read_sweep.rs", "read_switches.rs", "read_handlers.rs")},
              "modules": {}, "issues": {}, "workers": args.workers}
    counts, diagnostics = Counter(), Counter()
    with TemporaryDirectory(prefix="jvm-modules-") as directory:
        root = Path(directory)
        reader = build_driver(args.rlib, root, handlers=not args.skip_handlers)
        handlers = None if args.skip_handlers else root / "handlers.idx"
        tables = build_driver(args.rlib, root, "read_switches")
        index = root / "switches.idx"
        for archive in files:
            print(archive.name, flush=True)
            item = {"module_sha256": digest(archive)}
            report["modules"][archive.stem] = item
            try:
                classes = reference(args.jdk_bin, archive, root, switches=index, handlers=handlers)
                if handlers is not None:
                    item["handlers_sha256"] = digest(handlers)
                item["reference_sha256"] = digest(root / "methods.idx")
                item["tables_sha256"] = digest(index)
                item["classes"] = len(classes)
                item["methods"] = sum(n for _, n, _ in classes)
                with TemporaryDirectory(dir=root) as storage:
                    checked, record = sweep(args, archive, classes, Path(storage), reader, args.workers)
                item.update(verified=checked, run=record)
                item["switches"], sites = read_tables(tables, index)
                assert item["switches"]["classes"] <= len(classes)
                api = checked["api"]
                counts.update(checked["counts"])
                counts.update({k: v for k, v in api.items() if k != "diagnostics"})
                counts.update(classes=len(classes), modules=1, sites=sites,
                              keys=item["switches"]["entries"], empty=int(not item["methods"]))
                diagnostics.update(api["diagnostics"])
                if api["missing_instructions"] or checked["counts"]["failed"]:
                    report["issues"][archive.stem] = "missing instructions or failed rows"
            except Exception as error:
                # Preserve the other modules' independent measurements. Keep
                # machine-specific paths and stack traces out of the report.
                report["issues"][archive.stem] = type(error).__name__
                traceback.print_exc()
    report["totals"] = dict(counts)
    report["diagnostics"] = dict(diagnostics)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "exe", "rlib", "report"):
        p.add_argument(name, type=lambda v: Path(v).resolve())
    p.add_argument("--workers", type=int, choices=range(1, 5), default=4)
    p.add_argument("--skip-handlers", action="store_true",
                   help="Also allow older builds which have no public exception reader")
    args = p.parse_args()
    args.previous = None
    assert __debug__ and not args.report.exists()
    report = check(args)
    with args.report.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(report["totals"])
    if report["issues"]:
        raise SystemExit(f"Review module failures: {report['issues']}")
