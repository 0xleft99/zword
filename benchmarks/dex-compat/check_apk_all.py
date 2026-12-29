#!/usr/bin/env python3
"""Check streaming all-member analysis against independently completed APK windows."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from build_jni import run
from check import invoke
from check_apk import fixture_entry, fixtures, sha


def build_extra(source, d8, work):
    """Emit 35 native declarations, including 26 without an export."""
    src = Path(__file__).parent / "JniProbe.java"
    java = work / "JniProbe.java"
    extra = "".join(f"    public static native int extra{i}(int x);\n" for i in range(26))
    java.write_bytes((src.read_text().rstrip().removesuffix("}") + extra + "}\n").encode())
    run("javac", "--release", "8", "-d", work, java)
    run("java", "-cp", d8, "com.android.tools.r8.D8", "--min-api", "28", "--release",
        "--output", work, work / "zword/fixture/JniProbe.class")
    path = work / "many.apk"
    with ZipFile(source) as base, ZipFile(path, "x") as dest:
        def put(name, data):
            dest.writestr(fixture_entry(name), data)

        put("AndroidManifest.xml", base.read("AndroidManifest.xml"))
        put("classes.dex", (work / "classes.dex").read_bytes())
        put("assets/unused.bin", b"not selected")
        for i in range(2, 14):
            put(f"classes{i}.dex", base.read("classes2.dex"))
        put("assets/bad.dex", b"dex\n039\0")
        put("resources.arsc", base.read("resources.arsc"))
        for name in base.namelist():
            if name.endswith(".so"):
                put(name, base.read(name))
    return path


def shared_profile(source, work):
    """Three entries, two different ELF contents and one native profile."""
    path = work / "shared-profile.apk"
    with ZipFile(source) as base, ZipFile(path, "x") as dest:
        lib = base.read("lib/arm64-v8a/libprobe.so")
        # Change only an ELF identification padding byte in our test library.
        other = bytearray(lib)
        other[15] ^= 1
        for name, data in (("one", lib), ("two", other), ("copy", lib)):
            dest.writestr(fixture_entry(f"lib/arm64-v8a/lib{name}.so"), data)
    return path


def stream(exe, apk, store, workers, budget=None, by_id=False):
    source = ("--binary-id", sha(apk.read_bytes())) if by_id else ("--path", apk)
    cmd = [exe, "apk-analyze", *source, "--store", store, "--all", "--workers", str(workers)]
    if budget is not None:
        cmd.extend(["--max-expanded-bytes", str(budget)])
    p = subprocess.run(cmd, capture_output=True, timeout=180)
    if p.returncode:
        raise RuntimeError(f"full export exited {p.returncode}: {p.stderr[:512]!r}")
    records = [json.loads(line) for line in p.stdout.splitlines()]
    first, last = records[0], records[-1]
    assert (first["record"], last["record"]) == ("inventory", "summary")
    result = last["summary"]
    assert result["binary_id"] == first["binary_id"] == sha(apk.read_bytes())
    assert result["inventory"] == first["inventory"]
    members, declarations, counts = [], [], {}
    for record in records[1:-1]:
        if record["record"] == "member":
            members.append(record["member"])
            continue
        assert record["record"] == "jni", record
        page, m = record["page"], members[-1]
        assert m["index"] == record["dex_member_index"] and m["role"] == "dex"
        assert page["runtime_resolution"] == "unknown" and 0 < len(page["rows"]) <= 16
        assert page["offset"] == counts.get(m["index"], 0)
        end = page["offset"] + len(page["rows"])
        assert end <= page["total"] == m["detail"]["native_declarations"]
        assert page["next_offset"] == (end if end < page["total"] else None)
        counts[m["index"]] = end
        assert all(r["dex_member_index"] == m["index"] for r in page["rows"])
        declarations.extend(page["rows"])
    assert sum(result["members"].values()) == result["inventory"]["selected"] == len(members)
    unique = {}
    repeated = 0
    for member in members:
        detail = member["detail"] or {}
        if "sweep" not in detail:
            continue
        sweep = detail["sweep"]
        assert member["binary_id"] == sweep["binary_id"]
        key = member["binary_id"], sweep["sweep_id"]
        repeated += key in unique
        unique[key] = detail
    assert (result["unique_sweeps"], result["repeated_sweeps"]) == (len(unique), repeated)
    definitions = Counter()
    native = 0
    for detail in unique.values():
        if "definitions" in detail:
            assert sum(detail["definitions"].values()) == detail["sweep"]["method_count"]
            definitions.update(detail["definitions"])
        else:
            native += detail["sweep"]["candidate_count"]
    assert Counter(result["dex_definitions"]) == definitions
    assert sum(result["dex_methods"].values()) == sum(definitions.values())
    assert sum(result["native_candidates"].values()) == native
    assert len(declarations) == sum(result["jni_declarations"].values())
    assert result["static_bindings"] == sum(
        bool(c.get("binding_id")) for row in declarations for c in row["candidates"])
    for key, rows in (("members", members), ("jni_declarations", declarations)):
        assert Counter(result[key]) == Counter(row["status"] for row in rows)
    return result, members, declarations


def windows(exe, apk, store):
    parent = invoke(exe, "import", apk, store=store)["binary_id"]
    offset = 0
    members, declarations = [], []
    while True:
        def window(maximum=32, cursor=0):
            return invoke(exe, "apk-analyze", "--binary-id", parent, "--offset", offset, "--limit", 5,
                          "--max-methods", maximum, "--max-functions", maximum,
                          "--jni-limit", 7, "--jni-offset", cursor, store=store)
        for _ in range(16):
            data = window()
            if not any((m["detail"] or {}).get("sweep", {}).get("pending") for m in data["members"]):
                break
        else:
            raise AssertionError("unfinished fixture sweep")
        members.extend(window(0)["members"])
        jni = data["jni"]
        while True:
            declarations.extend(jni["rows"])
            cursor = jni["next_offset"]
            if cursor is None:
                break
            assert jni["offset"] < cursor <= jni["total"]
            jni = window(0, cursor)["jni"]
        offset = data["next_offset"]
        if offset is None:
            break
        assert offset == len(members)
    return members, declarations


def stable(members):
    """Normalize only per-invocation fields and optional run diagnostics."""
    result = json.loads(json.dumps(members))
    for m in result:
        detail = m["detail"] or {}
        if "sweep" in detail:
            progress = detail["sweep"]
            assert progress["pending"] == 0, m
            progress.pop("processed_this_call", None)
            zero = progress.pop("complete_zero_assumptions", None)
            assumed = progress.pop("complete_under_assumptions", None)
            if zero is not None or assumed is not None:
                assert zero + assumed == progress["complete"]
            assert detail.pop("stop_reason", "finished") == "finished"
            if detail.pop("published", None) is not None:
                run = detail.pop("native_run")
                assert run.pop("candidate_deadline_ms") == 120000
                assert 1 <= run.pop("workers") <= 2
                assert not any(run.values()), run
    return result


def test_case(exe, case, apk, root):
    window_rows, window_jni = windows(exe, apk, root / "windows")
    first, rows, jni = stream(exe, apk, root / "full", 2)
    later, reopened, saved = stream(exe, apk, root / "full", 1, by_id=True)
    assert first == later and jni == saved == window_jni, case
    assert stable(rows) == stable(reopened) == stable(window_rows), case
    for member in reopened:
        detail = member["detail"] or {}
        assert not detail.get("published") and not detail.get("sweep", {}).get("processed_this_call")
    if case == "shared-profile":
        plans = [m["detail"]["sweep"] for m in rows]
        assert len({p["sweep_id"] for p in plans}) == 1
        assert len({p["binary_id"] for p in plans}) == 2
        assert (first["unique_sweeps"], first["repeated_sweeps"]) == (2, 1)
        assert sum(first["native_candidates"].values()) == 2 * plans[0]["candidate_count"] > 0
    if case in ("main", "many"):
        assert sum("native_run" in m["detail"] for m in rows if m["detail"]) == 4
        assert first["static_bindings"] == 36 and first["status"] == "partial"
        assert first["unique_sweeps"] == 6 and first["repeated_sweeps"] == (11 if case == "many" else 0)
        assert len(jni) == (47 if case == "many" else 10)
        assert first["native_candidates"]["complete"] + first["native_candidates"]["partial"] == 36
        assert not first["native_candidates"]["failed"]
        assert sum(first["dex_methods"].values()) == (53 if case == "many" else 27)
        if case == "many":
            assert first["members"]["failed"] == 1
            assert rows[-1]["detail"]["abi_matches"] and len(rows) == 20
    print(case, len(rows), len(jni), first["static_bindings"])
    return first


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("exe", type=Path)
    p.add_argument("base", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("--d8", type=Path, help="optional SDK d8.jar for the multi-page ABI control")
    args = p.parse_args()
    result = {"exe": sha(args.exe.read_bytes()), "tests": {}}
    with TemporaryDirectory() as temp:
        work = Path(temp)
        samples = work / "samples"
        fixtures(args.base, samples)
        cases = {apk.stem: apk for apk in sorted(samples.glob("*.apk"))}
        cases["shared-profile"] = shared_profile(cases["main"], work)
        if args.d8:
            cases["many"] = build_extra(cases["main"], args.d8, work)
        for case, apk in cases.items():
            result["tests"][case] = test_case(args.exe, case, apk, work / case)
        apk = cases["main"]
        with ZipFile(apk) as archive:
            limit = sum(max(entry.file_size, entry.compress_size) for entry in archive.infolist()[:4])
        limited, _, jni = stream(args.exe, apk, work / "small", 1, limit)
        assert limited["budget_exclusions"] == 4 and limited["admitted_bytes"] == limit
        assert len(jni) == 10 and all(not c.get("binding_id") for row in jni for c in row["candidates"])
        assert not limited["static_bindings"] and limited["unique_sweeps"] == 2
        result["tests"]["budget"] = limited
    args.report.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
