"""Compare bounded CLI slices and full sweeps, checking every published row."""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
from statistics import median
import sys
from tempfile import TemporaryDirectory

# Use the same GNU time or Windows process counters as the JVM comparison.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jvm-locals"))
from measure_store import digest, host, timed_process

MODES = ("slices", "one", "four")


def measure(exe, source, kind, mode, root):
    stats = {stage: dict(ms=0, cpu_ms=0, rss_kib=0, calls=0, stdout_bytes=0)
             for stage in ("import", "prepare", "sweep", "resume")}
    store = root / "store"

    def call(stage, cmd, *args):
        data, cost = timed_process([exe, cmd, *map(str, args), "--store", store],
                                   root / "usage", timeout=1200)
        stat = stats[stage]
        stat["ms"] += cost["ms"]
        stat["cpu_ms"] += cost["cpu_ms"]
        stat["rss_kib"] = max(stat["rss_kib"], cost["rss_kib"])
        stat["calls"] += 1
        stat["stdout_bytes"] += len(data)
        return [json.loads(line) for line in data.splitlines()]

    key = call("import", "import", source)[0]["binary_id"]
    assert key == digest(source)
    plan = call("prepare", kind + "-sweep-prepare", key)[0]
    pin = plan["sweep_id"]
    total = plan["method_count" if kind == "cil" else "function_count"]
    budget = "--max-methods" if kind == "cil" else "--max-functions"
    assert total == plan["pending"] + plan.get("imported_function_count", 0)

    def run(stage, pending):
        if mode == "slices":
            while True:
                progress, = call(stage, kind + "-sweep-run", key, pin, budget, 32)
                done = progress["processed_this_call"]
                assert done == min(pending, 32)
                pending -= done
                assert progress["pending"] == pending
                if not pending:
                    break
            pages = []
            while True:
                page, = call(stage, kind + "-sweep-page", key, pin,
                             "--offset", 128 * len(pages), "--limit", 128)
                pages.append(page)
                if page["next_offset"] is None:
                    break
        else:
            progress, *pages = call(stage, kind + "-sweep-run", key, pin, "--all",
                                    "--workers", 1 if mode == "one" else 4, "--result-pages")
            assert progress["processed_this_call"] == pending
        assert progress["pending"] == 0
        assert progress["binary_id"] == key and progress["sweep_id"] == pin
        rows = []
        assert len(pages) == max(1, (total + 127) // 128)
        for page in pages:
            assert page["binary_id"] == key and page["sweep_id"] == pin
            assert page["offset"] == len(rows)
            assert len(page["entries"]) == min(128, total - len(rows))
            rows.extend(page["entries"])
            assert page["next_offset"] == (len(rows) if len(rows) < total else None)
        assert len(rows) == total
        for i, row in enumerate(rows):
            if kind == "cil":
                assert row["token"] == 0x06000001 + i
            else:
                assert row["function_index"] == i and row["imported"] == (i < plan["imported_function_count"])
            if not row.get("imported"):
                assert len(row["result"]["artifact_id"]) == 64
        counts = Counter(row["result"]["status"] for row in rows)
        for field in ("complete", "partial", "failed", "unsupported"):
            assert progress[field] == counts[field] + (counts["absent"] if field == "unsupported" else 0)
        encoded = json.dumps(rows, separators=(",", ":"), sort_keys=True).encode()
        return dict(binary_id=key, sweep_id=pin, rows=len(rows), counts=dict(counts),
                    rows_sha256=sha256(encoded).hexdigest())

    checked = run("sweep", plan["pending"])
    assert run("resume", 0) == checked
    return checked, stats


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("kind", choices=("cil", "wasm"))
    ap.add_argument("source", type=Path)
    ap.add_argument("report", type=Path)
    ap.add_argument("--cycles", type=int, default=1, help="Each cycle uses all six permutations")
    args = ap.parse_args()
    assert __debug__ and args.cycles > 0 and not args.report.exists()
    report = dict(system=host(), executable_sha256=digest(args.exe), source=args.source.name,
                  kind=args.kind, cycles=args.cycles, trials=[], medians={})
    for order in list(permutations(MODES)) * args.cycles:
        for mode in order:
            with TemporaryDirectory() as scratch:
                checks, stats = measure(args.exe, args.source, args.kind, mode, Path(scratch))
            assert report.setdefault("checks", checks) == checks
            report["trials"].append(dict(mode=mode, stats=stats))
            print(len(report["trials"]), mode, round(stats["sweep"]["ms"], 2), flush=True)
    for mode in MODES:
        samples = [r["stats"] for r in report["trials"] if r["mode"] == mode]
        report["medians"][mode] = {stage: {k: median(s[stage][k] for s in samples)
                                           for k in samples[0][stage]} for stage in samples[0]}
        print(mode, report["medians"][mode]["sweep"])
    with args.report.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
