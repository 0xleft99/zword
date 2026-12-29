"""Alternating Linux CLI measurements for new and resumed native sweeps."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from measure_package import digest, host, timed_process

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "tests/fixtures"
COUNTS = ("candidate_count", "complete", "partial", "unsupported", "failed", "pending")


def hash_json(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def trial(exe, binary, scratch, key, workers, include_text):
    store = scratch / "store"

    def call(*args):
        return json.loads(subprocess.check_output([exe, *args, "--store", store],
                                                  stderr=subprocess.PIPE, timeout=180))

    assert call("import", binary)["binary_id"] == key
    plan = call("sweep-prepare", key)
    n, sweep = plan["candidate_count"], plan["sweep_id"]
    assert n > 0 and plan["pending"] == n
    measurements = {}
    previous = None
    for phase, published in (("fresh", n), ("resume", 0)):
        cmd = [exe, "sweep-run", key, sweep, "--all", "--workers", str(workers), "--store", store]
        data, cost = timed_process(cmd, scratch / "rss", timeout=180)
        result = json.loads(data)
        progress = result["progress"]
        counts = {k: progress[k] for k in COUNTS}
        assert counts["candidate_count"] == n and counts["pending"] == 0
        assert result["published"] == published and (previous is None or counts == previous)
        previous = counts
        cost["store_bytes"] = sum(f.stat().st_size for f in store.rglob("*") if f.is_file())
        measurements[phase] = cost
    entries = []
    while len(entries) < n:
        page = call("sweep-page", key, sweep, "--offset", str(len(entries)), "--limit", "64")
        assert page["entries"] and page["offset"] == len(entries)
        entries.extend(page["entries"])
    assert len(entries) == n and page["next_offset"] is None
    rows = [e["result"] for e in entries]
    summary = {
        "sweep_id": sweep, "counts": counts, "rows_sha256": hash_json(rows),
        "inventory_sha256": hash_json([e["candidate"] for e in entries]),
        "graphs": dict(Counter(row["graph_status"] for row in rows)),
    }
    texts = {}
    if include_text:
        for row in rows:
            lines = []
            pin = row.get("decompilation_artifact_id")
            addr = hex(row["address"])
            if pin:
                while True:
                    data = call("read-decompilation", key, addr, pin, "--offset", str(len(lines)), "--limit", "64")
                    assert data["artifact_id"] == pin and data["graph_artifact_id"] == row["graph_artifact_id"]
                    lines.extend(item["text"] for item in data["lines"])
                    if data["next_offset"] is None:
                        break
                    assert data["lines"] and data["next_offset"] == len(lines)
            texts[addr] = hash_json([row["status"], row["graph_status"], lines])
    return measurements, summary, texts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("samples", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--repetitions", type=int, default=16)
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    assert not args.report.exists() and args.repetitions > 0 and args.workers > 0
    samples = args.samples.resolve()
    assert json.loads((samples / "manifest.json").read_bytes()) == json.loads((HERE / "expected-manifest.json").read_bytes())
    inputs = {"ios": samples / "ios-arm64-optimized-chained/Directions",
              "intel": samples / "mac-x86_64-optimized-chained/Directions",
              "elf": FIXTURES / "void_callees/aarch64.so",
              "pe": FIXTURES / "types/pdb/ta64.exe"}
    programs = {"before": args.before.resolve(), "after": args.after.resolve()}
    report = {
        "machine": host(), "workers": args.workers, "repetitions": args.repetitions,
        "programs": {k: {"sha256": digest(exe),
                         "version": subprocess.check_output([exe, "--version"], text=True).strip()}
                     for k, exe in programs.items()},
        "cases": {},
    }
    for name, sample in inputs.items():
        key = digest(sample)
        runs = {k: [] for k in programs}
        summaries, texts = {}, {}
        for i in range(args.repetitions):
            for k in (list(programs) if i % 2 == 0 else list(reversed(programs))):
                with TemporaryDirectory(prefix="zw-measure-") as tmp:
                    cost, summary, text = trial(programs[k], sample, Path(tmp), key, args.workers, not i)
                runs[k].append(cost)
                if i == 0:
                    summaries[k], texts[k] = summary, text
                assert summaries[k] == summary, (name, i, k)
        assert summaries["before"]["inventory_sha256"] == summaries["after"]["inventory_sha256"]
        assert texts["before"].keys() == texts["after"].keys()
        changed = [a for a in texts["before"] if texts["before"][a] != texts["after"][a]]
        middle = {
            k: {phase: {field: median(row[phase][field] for row in rows)
                        for field in rows[0][phase]} for phase in rows[0]}
            for k, rows in runs.items()
        }
        report["cases"][name] = {"sha256": key, "size": sample.stat().st_size, "trials": runs, "medians": middle,
                                "results": summaries, "status_or_text_changed": changed,
                                "text_comparisons": len(texts["before"])}
        print(name, middle, changed, flush=True)
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()
