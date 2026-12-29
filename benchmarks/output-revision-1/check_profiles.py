"""Exercise #190 with two trusted CLI builds in separate processes.

Stored full documents are content addressed. A batch entry can instead
require reconstruction with the exact semantic profile recorded at write time.
Test both paths and keep the two kinds of backward compatibility distinct.
"""
import base64
import hashlib
import json
import subprocess


def invoke(exe, store, *args, refused=None):
    result = subprocess.run([exe, *args, "--store", store],
                            capture_output=True, timeout=90)
    if refused:
        assert result.returncode != 0, args
        error = json.loads(result.stderr or result.stdout)
        assert error["status"] == "error" and refused in error["message"], error
        return
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout).decode("utf8", "replace")[-1200:])
    return json.loads(result.stdout)


def read_back(exe, store, key):
    page = invoke(exe, store, "read-decompilation", *key)
    binary, address, artifact = key
    assert (page["binary_id"], page["address"], page["artifact_id"]) == (binary, int(address, 16), artifact)
    text = "\n".join(line["text"] for line in page["lines"])
    digests = {}
    for kind in ("ir", "ssa", "hir"):
        offset = 0
        digest = hashlib.sha256()
        metadata = None
        while True:
            try:
                doc = invoke(exe, store, "read-semantic-document", *key, kind, "--offset", str(offset))
            except RuntimeError as error:
                # Some partial pipelines stop before HIR. Only a missing
                # optional document on the first page qualifies. Keep the
                # absence in the cross-reader comparison.
                if (kind == "hir" and not offset and json.loads(str(error)).get("message")
                        == "this decompilation artifact has no HIR document"):
                    break
                raise
            assert (doc["binary_id"], doc["address"], doc["artifact_id"], doc["document"]) == (
                binary, int(address, 16), artifact, kind)
            current = (doc["document_bytes"], doc["document_sha256"], doc["schema_version"])
            if metadata is None:
                metadata = current
            assert current == metadata
            data = base64.b64decode(doc["data_base64"], validate=True)
            assert doc["offset"] == offset and doc["page_bytes"] == len(data) > 0
            digest.update(data)
            offset += len(data)
            if doc.get("next_offset") is None:
                assert offset == doc["document_bytes"]
                break
            assert offset == doc["next_offset"] < doc["document_bytes"]
        digests[kind] = digest.hexdigest() if metadata else None
        if metadata:
            assert digests[kind] == metadata[1]
    return page["status"], text, digests


def shared(old, new, store, image, name):
    """Re-opening one profile must never promote the other profile's cache."""
    seen = {}
    for writer, reader in [(old, new), (new, old)] * 2:
        obj = invoke(writer, store, "decompile", image, name, "--detail", "full")
        key = (obj["binary_id"], obj["address"], obj["decompilation"]["artifact_id"])
        value = (key, obj["status"], obj["pseudocode"].rstrip("\n"))
        if writer in seen:
            assert seen[writer] == value
            continue
        seen[writer] = value
        saved = read_back(writer, store, key)
        assert saved[:2] == value[1:]
        # An explicit pin names the bytes, independent of the reader's defaults.
        assert saved == read_back(reader, store, key)
    assert seen[old][0][:2] == seen[new][0][:2]
    assert seen[old][0][2] != seen[new][0][2], name
    # ARM controls may change confidence with identical text. They still
    # need distinct artifacts. Require changed text on the other examples.
    if name in ("g2", "mulr", "ee_mul", "ee_plus_seven", "guarded"):
        assert seen[old][2] != seen[new][2], name
    return {label: seen[exe][0][2] for label, exe in [("0.2.6", old), ("r1", new)]}


def sweep(old, new, work, image, name):
    """Compare old-on-old and new-on-old with independent empty stores."""
    results = []
    for label, prepare, run in [("reference", old, old), ("resume", old, new), ("current", new, new)]:
        store = work / label
        single = invoke(prepare, store, "decompile", image, name)
        binary = single["binary_id"]
        plan = invoke(prepare, store, "sweep-prepare", binary)
        key = binary, plan["sweep_id"]
        total = plan["candidate_count"]
        assert 0 < plan["pending"] == total, (image.name, label, plan)
        if label == "current":
            invoke(old, store, "sweep-run", *key, "--max-candidates", "1",
                   refused="legacy sweep is read-only")
            assert invoke(new, store, "sweep-progress", *key)["pending"] == plan["pending"]
        pending = total
        while pending:
            done = invoke(run, store, "sweep-run", *key, "--max-candidates", "16")
            assert done["failed"] == 0 and 0 <= done["pending"] < pending, done
            pending = done["pending"]
        entries = []
        while len(entries) < total:
            page = invoke(run, store, "sweep-page", *key, "--offset", str(len(entries)), "--limit", "8")
            assert (page["binary_id"], page["sweep_id"]) == key
            assert page["offset"] == len(entries) and 0 < len(page["entries"]) <= 8
            entries.extend(page["entries"])
            assert page.get("next_offset") == (len(entries) if len(entries) < total else None)
        assert len(entries) == total
        pins = []
        for row in entries:
            entry = row["result"]
            pin = (binary, hex(entry["address"]), entry["decompilation_artifact_id"])
            assert pin[2]
            pins.append(pin)
            if label == "reference":
                assert read_back(new, store, pin) == read_back(old, store, pin)
            if label == "current":
                # A derived blob in a v140 sweep needs a recognized profile.
                read_back(new, store, pin)
                invoke(old, store, "read-semantic-document", *pin, "ssa",
                       refused="invalid storage layout v140 manifest")
        assert len({pin[1] for pin in pins}) == total, (image.name, pins)
        results.append((key, entries, pins))
    reference, resumed, current = results
    assert reference == resumed
    assert reference[0][0] == current[0][0] and reference[0][1] != current[0][1]
    assert {pin[:2] for pin in reference[2]} == {pin[:2] for pin in current[2]}
    assert set(reference[2]).isdisjoint(current[2])
    return {"0.2.6": reference[0][1], "r1": current[0][1], "entries": len(current[2])}


def check(old, new, work, fixtures, cpp=()):
    work.mkdir()
    pins = {}
    sweeps = {}
    for image, names in [("expressions.elf", ["g2", "mulr"]), ("machine-40.elf", ["clamp"]),
                         ("machine-183.elf", ["twice"]),
                         ("machine-8.elf", ["ee_mul", "ee_sync_l", "ee_sync_p"]),
                         ("ee-calls.elf", ["ee_plus_seven"]), ("guarded.bin", ["guarded"]),
                         ("vu-8.elf", ["ee_vu_alias"]), ("vu-math-8.elf", ["ee_vu_outer"])]:
        path = fixtures / image
        for name in names:
            pins[name] = shared(old, new, work / "both", path, name)
        sweeps[image] = sweep(old, new, work, path, names[0])
    # Warm text alone does not exercise the callee log. Rebuild each
    # detached document in a fresh process for all four Itanium targets.
    for image in cpp:
        pins[image.name] = shared(old, new, work / "both", image, "collect_ticks")
        sweeps[image.name] = sweep(old, new, work, image, "collect_ticks")
    return {"full_pins": pins, "sweeps": sweeps}
