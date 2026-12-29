#!/usr/bin/env python3
"""Cross-check APK windows, evidence and persisted native views on the local JNI fixture."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Timer
import warnings
from zipfile import ZipFile, ZipInfo

from check import invoke
from check_jni import headers
from check_mcp import Mcp


def sha(data):
    return sha256(data).hexdigest()


def aggregate(members):
    fields = ["complete", "partial", "unsupported", "failed", "pending"]
    return {k: sum(m["detail"]["sweep"][k] for m in members) for k in fields}


def fixture_entry(name):
    # Use a fixed timestamp, flags and uncompressed bytes across host OSes.
    info = ZipInfo(name)
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    return info


def fixtures(base, samples):
    samples.mkdir()
    for name in ("main", "wrong-abi", "ambiguous", "broken"):
        shutil.copyfile(base / f"{name}.apk", samples / f"{name}.apk")
    with ZipFile(samples / "main.apk") as src, ZipFile(samples / "duplicate.apk", "w") as out:
        for name in ["AndroidManifest.xml", "classes.dex", "classes.dex",
                     "classes2.dex", "lib/x86_64/libprobe.so"]:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                out.writestr(fixture_entry(name), src.read(name))
    # Preserve ZIP directory metadata, including the CRC, but change one stored entry.
    duplicate = samples / "duplicate.apk"
    with ZipFile(duplicate) as apk:
        data = bytearray(duplicate.read_bytes())
        pos = data.index(apk.read("classes2.dex"))
        data[pos + 100] ^= 128
        (samples / "bad-crc.apk").write_bytes(data)


def check(exe, base, work, client, save):
    def cli(*args):
        return invoke(exe, *args, store=work / "cli")

    def single(*args):
        # A separate, initially empty store. This must never inherit the
        # sweep's result, graph limits or preferred native profile.
        return invoke(exe, *args, store=work / "one")

    def rpc(tool, **args):
        body, _, _, error = client.call(tool, **args)
        assert not error, (tool, error)
        body.pop("untrusted_text", None)
        return body

    samples = work / "samples"
    apk = samples / "main.apk"
    digest = sha(apk.read_bytes())
    assert json.loads((base / "manifest.json").read_text())["hashes"][apk.name] == digest
    expected = {symbol: sig for symbol, sig in headers(base).values()}
    stats = {"exe": sha(exe.read_bytes()), "input": digest, "pending": [],
             "compared_windows": 0, "selected_binding_matches": 0, "render_matches": 0}

    def analyze(**opts):
        args = []
        for key, value in opts.items():
            args += ["--" + key.replace("_", "-"), samples / value if key == "path" else value]
        report = cli("apk-analyze", *args)
        other = rpc("analyze_android_apk", **opts)
        assert report == other, (opts, [k for k in report if report[k] != other.get(k)])
        stats["compared_windows"] += 1
        return report

    assert single("import", apk)["binary_id"] == digest
    independent = Counter()
    first = analyze(path=apk.name)
    assert first["status"] == "partial" and first["binary_id"] == digest
    assert first["inventory"]["selected"] == 8 and first["next_offset"] is None
    members = first["members"]
    assert members[0]["detail"]["manifest"]["label"]["value_data"] == 0x7f010000
    assert members[1]["detail"]["summary"]["entry_count"] == 2
    assert members[3]["detail"]["logical_files"] == 2
    with ZipFile(apk) as archive:
        for i, m in enumerate(members):
            assert m["index"] == i and m["name"] == archive.namelist()[i]
            assert m["binary_id"] == sha(archive.read(m["name"]))
    assert len({m["origin_id"] for m in members}) == len(members) == 8
    full = first
    for _ in range(12):
        rows = full["members"]
        assert full["jni"] == first["jni"]
        assert [(m["index"], m["origin_id"]) for m in rows] == [
            (m["index"], m["origin_id"]) for m in members]
        pending = aggregate(rows[2:])["pending"]
        stats["pending"].append(pending)
        if not pending:
            break
        full = analyze(binary_id=digest)
    assert stats["pending"] == [39, 20, 12, 4, 0]
    stats["dex"] = aggregate(rows[2:4])
    stats["elf"] = aggregate(rows[4:])
    assert [*stats["dex"].values()] == [17, 0, 10, 0, 0]
    assert sum(stats["elf"].values()) == 36 and stats["elf"]["failed"] == 0
    no_work = dict(max_methods=0, max_functions=0)
    # Re-open after the last slice. Per-call processing counts disappear and
    # the durable native statistics now include the assumption breakdown.
    stable = analyze(binary_id=digest, **no_work)
    assert stable["jni"] == full["jni"]
    rows = stable["members"]
    assert aggregate(rows[2:4]) == stats["dex"] and aggregate(rows[4:]) == stats["elf"]
    for offset in range(0, len(rows), 3):
        page = analyze(binary_id=digest, offset=offset, limit=3, **no_work)
        assert page["members"] == rows[offset:offset + 3]
        end = offset + len(page["members"])
        assert page["next_offset"] == (end if end < len(rows) else None)
        assert page["jni"]["rows"] == [
            r for r in full["jni"]["rows"] if offset <= r["dex_member_index"] < end]
    jni = full["jni"]
    assert jni["total"] == 10 and jni["runtime_resolution"] == "unknown"
    for i, declaration in enumerate(jni["rows"]):
        page = analyze(binary_id=digest, jni_offset=i, jni_limit=1, **no_work)["jni"]
        assert page["rows"] == [declaration] and page["total"] == 10
        assert page["next_offset"] == (i + 1 if i < 9 else None)
    stats["jni"] = dict(Counter(item["status"] for item in jni["rows"]))
    assert stats["jni"] == {"complete": 9, "unsupported": 1}
    pairs = [(r, c) for r in jni["rows"] for c in r["candidates"]]
    assert len(pairs) == len(set(c["binding_id"] for _, c in pairs)) == 36
    views, counts, reasons = {}, Counter(), Counter()
    for m in rows[4:]:
        bid = m["binary_id"]
        sweep = m["detail"]["sweep"]["sweep_id"]
        abi = m["detail"]["declared_abi"]
        assert m["detail"]["abi_matches"]
        native = cli("sweep-page", bid, sweep)
        other = rpc("read_sweep_page", binary_id=bid, sweep_id=sweep)
        assert native["next_offset"] is None and other["next_offset"] is None
        assert len(native["entries"]) == len(other["entries"]) == len(expected)
        views[abi] = {}
        for item, other_item in zip(native["entries"], other["entries"]):
            cand, result = item["candidate"], item["result"]
            symbol = cand["name"]
            assert other_item["candidate"]["name"] == symbol
            pin = result["decompilation_artifact_id"]
            assert other_item["result"]["decompilation_artifact_id"] == pin
            (row, link), = [(r, c) for r, c in pairs
                            if c["elf_member_index"] == m["index"] and c["symbol"] == symbol]
            assert link["address"] == hex(cand["address"]) and link["binary_id"] == bid
            bind = cli("android-jni-binding", digest, row["dex_member_index"], m["index"],
                       row["class_index"], row["method_index"])
            key = link["binding_id"]
            assert bind["binding_id"] == key and rpc("read_android_jni_binding", binding_id=key) == bind
            stats["selected_binding_matches"] += 1
            output = cli("android-jni-render", key, pin)
            assert output == rpc("render_android_jni", binding_id=key, native_artifact_id=pin)
            assert output["type_source"]["jni_signature"] == expected[symbol]
            assert output["native_graph_artifact_id"] == result["graph_artifact_id"]
            assert output["native_artifact_id"] == pin and output["native_status"] == result["decompilation_status"]
            assert output["runtime_resolution"] == "unknown" and output["address"] == link["address"]
            stats["render_matches"] += 1
            counts[output["status"]] += 1
            if "diagnostic" in output:
                reasons[output["diagnostic"]] += 1
            if output["status"] != "unsupported":
                assert output["lines"] and output["lines"][-1]["text"] == "}"
                assert output["status"] != "complete" or output["native_status"] == "complete"
            else:
                assert not output["lines"] and output["diagnostic"]
            one = single("decompile", base / (abi + ".so"), link["address"], "--detail", "full")
            assert one["binary_id"] == bid and one["address"] == link["address"]
            one_pin = one["decompilation"]["artifact_id"]
            a = cli("read-decompilation", bid, link["address"], pin)
            b = single("read-decompilation", bid, link["address"], one_pin)
            for field in ("lines", "coverage", "status", "ir_status", "ssa_status", "unknown_count"):
                assert a[field] == b[field], (symbol, field)
            independent["native_page_matches"] += 1
            independent["same_pins"] += int(one_pin == pin)
            independent[f'schema_{a["schema_version"]}_vs_{b["schema_version"]}'] += 1
            second = single("android-jni-binding", digest, row["dex_member_index"], m["index"],
                            row["class_index"], row["method_index"])
            assert second == bind
            typed = single("android-jni-render", key, one_pin)
            independent["typed_matches"] += int(
                typed["lines"] == output["lines"] and typed["status"] == output["status"])
            views[abi][symbol] = output
        assert set(views[abi]) == set(expected)
    stats.update(rendered=dict(counts), renderer_diagnostics=dict(reasons),
                 independent_single_function=dict(independent))
    assert stats["selected_binding_matches"] == stats["render_matches"] == 36
    if not counts["unsupported"]:
        assert independent["typed_matches"] == 36
    offline = work / "detached"
    shutil.copytree(work / "cli", offline, ignore=shutil.ignore_patterns("input.bin"))
    assert not any(offline.rglob("input.bin")) and any((work / "cli").rglob("input.bin"))
    stats["offline_matches"] = 0
    for library in views.values():
        for output in library.values():
            saved = invoke(exe, "android-jni-render", output["binding_id"],
                           output["native_artifact_id"], store=offline)
            assert saved == output
            stats["offline_matches"] += 1
    if save:
        save.write_text(json.dumps(views, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    bad = analyze(path="bad-crc.apk", **no_work)
    assert bad["members"][3]["status"] == "failed" and bad["members"][4]["detail"]["abi_matches"]
    dup = analyze(path="duplicate.apk", **no_work)
    left, right = dup["members"][1:3]
    assert left["duplicate_name"] and right["duplicate_name"]
    assert left["binary_id"] == right["binary_id"] and left["origin_id"] != right["origin_id"]
    assert all(not r["candidates"] for r in dup["jni"]["rows"])
    broken = analyze(path="broken.apk", **no_work)
    assert all(not r["candidates"] for r in broken["jni"]["rows"])
    wrong = analyze(path="wrong-abi.apk", **no_work)
    assert any(m["detail"].get("abi_matches") is False for m in wrong["members"] if m["detail"])
    ambiguous = analyze(path="ambiguous.apk", **no_work)
    assert all(r["status"] != "complete" for r in ambiguous["jni"]["rows"] if r["method"] == "select")
    stats["controls"] = ["bad-crc", "duplicate", "broken", "wrong-abi", "ambiguous"]
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("base", type=Path, help="build_jni.py output with the split 041 second DEX")
    parser.add_argument("report", type=Path)
    parser.add_argument("--views", type=Path, help="optional local output for the ABI comparison")
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        work = Path(temp)
        fixtures(args.base, work / "samples")
        client = Mcp(args.server.resolve(), work / "rpc", work / "samples",
                     tools="android,core,bytecode,read_sweep_page",
                     extra=("--no-local-session",), client="apk-compat")
        timer = Timer(240, client.p.kill)
        timer.start()
        try:
            result = check(args.exe, args.base, work, client, args.views)
        finally:
            timer.cancel()
            client.close()
        result["server"] = sha(args.server.read_bytes())
        print(result["pending"], result["rendered"], result["render_matches"])
        args.report.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
