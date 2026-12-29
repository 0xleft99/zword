"""Alternating Linux release CLI runs over the same local JDK archive."""

import argparse
from collections import Counter
import json
from pathlib import Path
from statistics import median
import sys
import subprocess
from tempfile import TemporaryDirectory

from jdk_corpus import CLASSES, HERE, corpus, decode, digest, run, trial

sys.path.insert(0, str(HERE.parent / "macho-runtime"))
from measure_package import host, timed_process


def measure(exe, jar, root, workers=0, include_pages=False):
    stats = {phase: Counter() for phase in ("fresh", "resume")}

    def observe(phase, cmd):
        data, cost = timed_process(cmd, root / "rss", timeout=120)
        item = stats[phase]
        item["calls"] += 1
        item["stdout_bytes"] += len(data)
        item["ms"] += cost["ms"]
        item["cpu_ms"] += cost["cpu_ms"]
        item["rss_kib"] = max(item["rss_kib"], cost["rss_kib"])
        if "--result-pages" in cmd:
            return decode(data, cmd[2], cmd[3])
        return json.loads(data)

    _, _, summary = trial(exe, jar, root, observe, workers=workers, include_pages=include_pages)
    store = root / "store"
    # Sizes of snapshot records can vary with filesystem identity. Keep every
    # observation, and check the complete ordered result rows separately.
    stats["resume"]["store_bytes"] = sum(f.stat().st_size for f in store.rglob("*") if f.is_file())
    return stats, summary


def sample(args, root):
    if args.repetitions < 2 or args.repetitions % 2:
        raise ValueError("Use a positive even number of pairs")
    jar, _ = corpus(args.jdk_bin, root)
    modes = {"before": (args.before, 0), "after": (args.after, 0)}
    if args.full:
        if args.repetitions % 4:
            raise ValueError("Use a multiple of four for a balanced rotation")
        modes.update({"serial": (args.after, 1), "parallel": (args.after, 4)})
    versions = list(modes)
    filesystem = subprocess.check_output(["stat", "-f", "-c", "%T", root], text=True).strip()
    result = {"system": host(), "filesystem": filesystem, "jdk": run(args.jdk_bin / "javap", "-version").strip(),
              "archive_sha256": digest(jar), "archive_bytes": jar.stat().st_size,
              "classes": CLASSES, "pairs": args.repetitions, "slice": 32,
              "versions": {v: digest(modes[v][0]) for v in versions},
              "workers": {v: modes[v][1] for v in versions}, "include_pages": args.include_pages,
              "checks": {}, "medians": {}, "records": []}
    assert result["versions"]["before"] != result["versions"]["after"]
    for i in range(args.repetitions):
        # Each mode runs in every position. Reverse the next rotation.
        order = versions[::-1] if args.full and (i // len(versions)) % 2 else versions
        start = i % len(order)
        for version in order[start:] + order[:start]:
            exe, workers = modes[version]
            with TemporaryDirectory(dir=root) as scratch:
                stats, summary = measure(exe, jar, Path(scratch), workers, args.include_pages)
            expected = result["checks"].setdefault(version, summary)
            assert summary == expected, (version, i, summary, expected)
            result["records"].append({"pair": i, "version": version, **stats})
            print(i, version, round(stats["fresh"]["ms"], 2), round(stats["fresh"]["cpu_ms"], 2),
                  stats["resume"]["store_bytes"], summary["rows_sha256"][:12], flush=True)
    old, new = (result["checks"][v] for v in versions[:2])
    if args.full:
        assert old == new == result["checks"]["serial"] == result["checks"]["parallel"]
    else:
        assert old["counts"] == new["counts"] and old["sweep_id"] != new["sweep_id"]
    for version in versions:
        rows = [row for row in result["records"] if row["version"] == version]
        result["medians"][version] = {
            phase: {k: median(r[phase][k] for r in rows) for k in rows[0][phase]}
            for phase in ("fresh", "resume")
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "after", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    parser.add_argument("--repetitions", type=int, default=16)
    parser.add_argument("--full", action="store_true",
                        help="Compare the same profile using slices and one or four workers")
    parser.add_argument("--include-pages", action="store_true",
                        help="Include reading all result pages during fresh runs and replay")
    args = parser.parse_args()
    assert not args.report.exists()
    with TemporaryDirectory(prefix="jvm-timing-") as root:
        result = sample(args, Path(root))
    with args.report.open("x", encoding="utf8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    print(result["medians"])


if __name__ == "__main__":
    main()
