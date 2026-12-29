"""Measure the declared file-offset layout of the project's mixed.S."""
import base64
import json
import subprocess


def measure(exe, work, image, declared):
    def ask(*args):
        cmd = [str(exe), *args, "--store", str(work / "raw-store")]
        result = subprocess.run(cmd, capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError(result.stderr.decode("utf8", errors="replace")[-1300:])
        return json.loads(result.stdout)

    args = ["firmware", "select", str(image), "--arch", "arm", "--base", "0x20040000"]
    if declared:
        args += ["--code-range", "0:0x40:arm", "--code-range", "0x40:0x80:thumb"]
    view = ask(*args)
    key = view["binary_id"]
    plan = ask("sweep-prepare", key)
    output = []
    for name in ("first", "replay"):
        path = work / ("mixed-" + name + ".tsv")
        ask("sweep-export", key, "--output", str(path), "--workers", "1")
        output.append(path.read_bytes())
    assert output[0] == output[1]
    bodies = {}
    for row in output[0].splitlines():
        raw, status, code, _ = row.split(b"\t")
        address = raw.decode("ascii")
        assert address not in bodies
        if declared:
            assert status == b"complete"
        bodies[address] = base64.b64decode(code, validate=True).decode("utf8")
    start = bodies.get("0x20040000", "")
    parts = ["__cpsid_if()", "__arm_mcr(", "sub_20040040(", "__enable_irq()"]
    positions = [start.find(part) for part in parts]
    if declared:
        assert len(bodies) == plan["candidate_count"]
        assert "sub_20040050(" in bodies["0x20040040"]
        assert " + 1" in bodies["0x20040050"]
        # These would both match a pattern-only search.
        assert not {"0x2004002c", "0x20040088"} & bodies.keys()
    return dict(declared=declared, entries=sorted(bodies), startup=start,
                startup_complete=positions[0] >= 0 and positions == sorted(positions),
                decoded=plan["decoded_instructions"], discovery=plan["discovery_status"])
