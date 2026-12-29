"""Compare every JVM dispatch table in a JMOD with the JDK 17 instruction visitor."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

from full_sweep import HERE, SUFFIX, build_driver, digest, reference, run


def read_tables(driver, tables):
    data = subprocess.run([driver, tables], check=True, capture_output=True, timeout=600)
    fields = ("classes methods tableswitch lookupswitch entries pages maximum_cases empty "
              "over_16_keys over_96_keys over_1024_bytes backward_targets "
              "padding_0 padding_1 padding_2 padding_3").split()
    values = dict(zip(fields, map(int, data.stdout.split()), strict=True))
    sites = values["tableswitch"] + values["lookupswitch"]
    assert sites == sum(values[f"padding_{i}"] for i in range(4))
    assert values["pages"] >= sites >= values["methods"] >= values["classes"]
    return values, sites


def check(args):
    module = args.jdk_bin.parent / "jmods" / (args.module + ".jmod")
    with TemporaryDirectory(prefix="jvm-table-") as temp:
        root = Path(temp)
        driver = build_driver(args.rlib, root, "read_switches")
        tables = root / "switches.idx"
        classes = reference(args.jdk_bin, module, root, switches=tables)
        values, sites = read_tables(driver, tables)
        assert values["classes"] <= len(classes)
        return {"system": platform.platform(), "javac": run(args.jdk_bin / ("javac" + SUFFIX),
                                                            "-version").strip(),
                "rustc": run("rustc", "--version").strip(), "module": args.module,
                "module_sha256": digest(module), "rlib_sha256": digest(args.rlib),
                "reference_sha256": digest(root / "methods.idx"), "tables_sha256": digest(tables),
                "java_driver_sha256": digest(HERE / "JdkMethods.java"),
                "rust_driver_sha256": digest(HERE / "read_switches.rs"),
                "classes": len(classes), "methods": sum(n for _, n, _ in classes),
                "switches": values, "default_targets": sites, "all_targets": sites + values["entries"]}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "rlib", "report"):
        p.add_argument(name, type=lambda v: Path(v).resolve())
    p.add_argument("--module", default="java.base")
    args = p.parse_args()
    assert __debug__ and not args.report.exists()
    report = check(args)
    with args.report.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(report["switches"])
