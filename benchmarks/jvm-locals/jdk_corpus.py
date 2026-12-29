"""Compare whole-archive JVM sweeps on a fixed local JDK 17 sample.

Only source filenames, hashes and measurements go into the report. Never
load or execute the class files. The JDK classes stay in temporary storage.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
import zipfile

from fixtures import HERE, SUFFIX, digest, disassembly, run, write_jar

sys.path.insert(0, str(HERE.parent / "dex-compat"))
from check import invoke

CLASSES = """
java/io/BufferedReader java/io/ByteArrayOutputStream java/io/PrintWriter
java/lang/AbstractStringBuilder java/lang/Integer java/lang/String
java/nio/ByteBuffer java/nio/charset/CharsetDecoder java/time/LocalDate
java/util/ArrayList java/util/Arrays java/util/HashMap java/util/HashMap$TreeNode
java/util/Optional java/util/concurrent/CompletableFuture
java/util/concurrent/ConcurrentLinkedQueue java/util/function/Predicate
java/util/regex/Matcher java/util/stream/IntPipeline java/util/zip/ZipInputStream
""".split()
STATES = ("complete", "partial", "unsupported", "failed", "absent")


def corpus(jdk, root):
    inputs = {}
    path = root / "base-sample.jar"
    with zipfile.ZipFile(jdk.parent / "jmods/java.base.jmod") as base:
        for cls in CLASSES:
            name = cls + ".class"
            sample = root / name
            sample.parent.mkdir(parents=True, exist_ok=True)
            sample.write_bytes(base.read("classes/" + name))
            inputs[digest(sample)] = (name, sample)
    assert len(inputs) == len(CLASSES)
    write_jar(path, ((name, p.read_bytes()) for name, p in inputs.values()))
    return path, inputs


def hash_json(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_rows(progress, rows):
    counts = Counter(row["result"]["status"] for row in rows)
    assert len(rows) == progress["method_count"] and not progress["pending"]
    assert set(counts) <= set(STATES)
    assert counts["unsupported"] + counts["absent"] == progress["unsupported"]
    for k in ("complete", "failed", "partial"):
        assert counts[k] == progress[k]
    return {"sweep_id": progress["sweep_id"], "method_count": len(rows),
            "rows_sha256": hash_json(rows), "counts": {k: counts[k] for k in STATES}}


def decode(data, key, sweep):
    progress, *pages = map(json.loads, data.splitlines())
    assert progress["binary_id"] == key and progress["sweep_id"] == sweep
    assert pages
    rows = []
    for page in pages:
        assert page["binary_id"] == key and page["sweep_id"] == sweep
        assert page["offset"] == len(rows) and len(page["entries"]) <= 128
        assert page["entries"] or progress["method_count"] == 0
        rows.extend(page["entries"])
        assert page["next_offset"] == (len(rows) if len(rows) < progress["method_count"] else None)
    assert len(rows) == progress["method_count"]
    return progress, rows


def trial(exe, jar, root, observe=None, *, workers=0, include_pages=False):
    store = root / "store"

    def call(*args):
        return invoke(exe, *args, store=store)

    key = call("import", jar)["binary_id"]
    assert key == digest(jar)
    plan = call("jvm-sweep-prepare", key)
    n, sweep = plan["method_count"], plan["sweep_id"]
    assert n > 0 and n == plan["pending"]
    def collect(request):
        rows = []
        while len(rows) < n:
            page = request("jvm-sweep-page", key, sweep, "--offset", str(len(rows)), "--limit", "128")
            assert page["entries"] and page["offset"] == len(rows)
            rows.extend(page["entries"])
        assert len(rows) == n and page["next_offset"] is None
        return rows

    expected = None
    for phase in ("fresh", "resume"):
        def request(*args):
            if observe:
                return observe(phase, [exe, *args, "--store", store])
            if "--result-pages" in args:
                return decode(run(exe, *args, "--store", store), key, sweep)
            return call(*args)

        remaining = n if phase == "fresh" else 0
        if workers:
            reply = request("jvm-sweep-run", key, sweep, "--all", "--workers", str(workers),
                            *(["--result-pages"] if include_pages else []))
            if include_pages:
                part, rows = reply
            else:
                part = reply
            assert part["processed_this_call"] == remaining and part["pending"] == 0
        else:
            while True:
                part = request("jvm-sweep-run", key, sweep, "--max-methods", "32")
                processed = part["processed_this_call"]
                assert processed == min(32, remaining)
                remaining -= processed
                assert part["pending"] == remaining
                if not remaining:
                    break
            if include_pages:
                rows = collect(request)
        if include_pages:
            if expected is not None:
                assert rows == expected
            expected = rows
    if not include_pages:
        rows = collect(call)
    return call, rows, check_rows(part, rows)


def read_method(call, row, raw):
    result = row["result"]
    key, index = row["class_binary_id"], row["method_index"]
    pin = result["artifact_id"]
    lines = []
    while True:
        page = call("jvm-read-decompilation", key, index, pin, "--offset", len(lines),
                    "--limit", 64)
        assert page["offset"] == len(lines)
        lines.extend(page["lines"])
        if page["next_offset"] is None:
            break
        assert page["lines"] and page["next_offset"] == len(lines) <= 65535
    meta = page["artifact"]
    assert meta["artifact_id"] == pin and meta["line_count"] == len(lines)
    assert meta["status"] == result["status"]
    for line in lines:
        start = line["file_offset"]
        assert start == meta["method"]["code"]["file_offset"] + line["offset"]
        assert raw[start:start + line["byte_length"]].hex() == line["bytes_hex"]
    return meta, lines


def compare(args, root):
    jar, inputs = corpus(args.jdk_bin, root)
    javap = args.jdk_bin / ("javap" + SUFFIX)
    report = {"system": platform.platform(), "javap": run(javap, "-version").strip(),
              "archive_sha256": digest(jar), "archive_bytes": jar.stat().st_size,
              "classes": {}, "changed": [], "noncomplete": []}
    views = []
    for version in ("before", "after"):
        exe, scratch = getattr(args, version), root / version
        scratch.mkdir()
        call, rows, summary = trial(exe, jar, scratch)
        report[version] = dict(summary, cli_sha256=digest(exe))
        print(version, summary["counts"], flush=True)
        view = {(r["class_binary_id"], r["method_index"]): r for r in rows}
        assert len(view) == len(rows)
        views.append((call, view))
    assert views[0][1].keys() == views[1][1].keys()
    assert report["before"]["sweep_id"] != report["after"]["sweep_id"]
    for key, (name, path) in inputs.items():
        listing = disassembly(javap, path)
        raw = path.read_bytes()
        instructions = 0
        for index, (descriptor, ops) in enumerate(listing):
            pair = []
            for call, view in views:
                meta, lines = read_method(call, view[key, index], raw)
                assert meta["method"]["descriptor"]["value"] == descriptor, (name, index)
                actual = [(line["offset"], line["mnemonic"]) for line in lines]
                assert actual == ops, (name, index, list(set(actual) ^ set(ops))[:6])
                pair.append((meta["status"], lines, meta["diagnostics"]))
            instructions += len(ops)
            if pair[0] != pair[1]:
                report["changed"].append({"class": name, "method_index": index,
                                          "before": pair[0][0], "after": pair[1][0]})
            if pair[1][0] not in ("complete", "absent"):
                report["noncomplete"].append({"class": name, "method_index": index,
                                              "status": pair[1][0], "issues": len(pair[1][2])})
        report["classes"][name] = {"sha256": key, "bytes": len(raw),
                                   "methods": len(listing), "instructions": instructions}
        print(name, len(listing), instructions, flush=True)
    for field in ("methods", "instructions", "bytes"):
        report[field] = sum(c[field] for c in report["classes"].values())
    assert report["methods"] == len(views[0][1])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "after", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    args = parser.parse_args()
    assert not args.report.exists()
    with TemporaryDirectory(prefix="jvm-library-") as scratch:
        result = compare(args, Path(scratch))
    with args.report.open("x", encoding="utf8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    print(result["methods"], result["instructions"], "changed", len(result["changed"]))
    if result["changed"] or result["after"]["counts"]["failed"]:
        raise SystemExit("Inspect method differences and failures")


if __name__ == "__main__":
    main()
