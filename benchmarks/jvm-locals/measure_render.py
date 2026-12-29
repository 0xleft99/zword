"""Time JVM rendering on already decoded instructions in one Linux process."""
import argparse
import json
from pathlib import Path
import shutil
from statistics import median
import sys
from tempfile import TemporaryDirectory

from jdk_corpus import HERE, corpus, digest, run

sys.path.insert(0, str(HERE.parent / "macho-runtime"))
from measure_package import host

MODULES = ("jvm.rs", "jvm/switch.rs", "jvm/invocation.rs", "jvm_dynamic.rs", "jvm_ops.rs", "jvm_pseudocode.rs",
           "jvm_pseudocode/locals.rs")


def profile(args, root):
    assert args.pairs > 0 and args.pairs % 2 == 0
    jar, inputs = corpus(args.jdk_bin, root)
    module_ids = {}
    for name in MODULES:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(args.src / name, target)
        module_ids[name] = digest(target)
    driver = root / "render.rs"
    shutil.copyfile(HERE / "render.rs", driver)
    runner = root / "render"
    run("rustc", "--edition", "2024", "-O", "-A", "dead_code",
        "-L", f"dependency={args.serde.parent}", "--extern", f"serde={args.serde}",
        driver, "-o", runner)
    lines = run(runner, str(args.pairs), *(p for _, p in inputs.values())).splitlines()
    complete, absent, rows = map(int, lines[0].split())
    times = [[None, None] for _ in range(args.pairs)]
    for line in lines[1:]:
        pair, checked, ns = map(int, line.split())
        assert times[pair][checked] is None and ns > 0
        times[pair][checked] = ns
    medians = [median(v) / 1e6 for v in zip(*times)]
    return {"system": host(), "rustc": run("rustc", "--version").strip(),
            "serde_sha256": digest(args.serde), "module_sha256": module_ids,
            "driver_sha256": digest(driver), "archive_sha256": digest(jar),
            "complete": complete, "absent": absent, "partial": 0, "unsupported": 0,
            "failed": 0, "rows": rows, "pairs": args.pairs,
            "median_ms": {"v2": medians[0], "v3": medians[1]},
            "paired_ms": median(b - a for a, b in times) / 1e6,
            "ns_v2_v3": times}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "serde", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    parser.add_argument("--src", type=Path, default=HERE.parents[1] / "src")
    parser.add_argument("--pairs", type=int, default=64)
    args = parser.parse_args()
    assert not args.report.exists()
    with TemporaryDirectory(prefix="jvm-render-") as scratch:
        result = profile(args, Path(scratch))
    with args.report.open("x", encoding="utf8") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")
    print(result["rows"], result["median_ms"], result["paired_ms"])


if __name__ == "__main__":
    main()
