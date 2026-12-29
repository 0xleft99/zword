"""Compare two libtest builds of tests/macho_metadata_pages.rs in alternating order."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
from statistics import median
import subprocess


def measure(exe, old):
    run = subprocess.run(
        [exe, "--nocapture", "--test-threads", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90,
    )
    rows = [json.loads(s[s.index("{"):]) for s in run.stdout.splitlines() if '{"elapsed_us"' in s]
    assert len(rows) == 1, run.stdout
    row = rows[0]
    assert (row["rows"], row["offset"], row["returned"]) == (65536, 65527, 8)
    assert row["peak_growth_bytes"] == row["peak_after"] - row["peak_before"]
    # The same test checks every returned value before the new heap ceiling.
    # Accept only that specific failure for the baseline.
    if old and run.returncode:
        assert run.returncode == 101 and "page grew the live high-water mark" in run.stdout, run.stdout
        assert row["peak_growth_bytes"] > 2 * 1024 * 1024
    else:
        assert run.returncode == 0 and "1 passed" in run.stdout, run.stdout
    row["test_status"] = run.returncode
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--repetitions", type=int, default=11)
    args = parser.parse_args()
    assert args.repetitions > 0 and not args.report.exists()
    exes = {"before": args.before.resolve(), "after": args.after.resolve()}
    trials = {key: [] for key in exes}
    for i in range(args.repetitions):
        for key in (list(exes) if i % 2 == 0 else reversed(exes)):
            trials[key].append(measure(exes[key], key == "before"))
    assert len({r["reply_bytes"] for rows in trials.values() for r in rows}) == 1
    report = {
        "machine": platform.platform(), "repetitions": args.repetitions,
        "executables_sha256": {key: sha256(p.read_bytes()).hexdigest() for key, p in exes.items()},
        "trials": trials,
        "median": {
            key: {field: median(row[field] for row in rows) for field in rows[0]}
            for key, rows in trials.items()
        },
    }
    with args.report.open("x", encoding="utf8") as dest:
        json.dump(report, dest, indent=2)
        dest.write("\n")
    print(json.dumps(report["median"]))


if __name__ == "__main__":
    main()
