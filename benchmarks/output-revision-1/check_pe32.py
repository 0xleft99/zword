"""Measure PE32 discovery on the repository's own i686 compiler fixtures."""
import hashlib
import json
from pathlib import Path
import subprocess


def measure(exe, work, image):
    def ask(action, *args):
        proc = subprocess.run([str(exe), action, str(image), *args, "--store", str(work / "store")],
                              capture_output=True, timeout=240)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode("utf8", errors="replace")[-1500:])
        return json.loads(proc.stdout)

    listing = ask("classes", "--limit", "100")
    assert listing["abi"] == "msvc" and listing["next_offset"] is None
    targets = set()
    for item in listing["classes"]:
        name = item["name"]
        cls = ask("class", name)["class"]
        for table in cls["vtables"]:
            for slot in table["slots"]:
                target = slot.get("target", "")
                if target and target.startswith("0x"):
                    targets.add(int(target, 16))
    assert targets
    path = work / (image.name + ".tsv")
    ask("sweep-export", "--output", str(path), "--workers", "1")
    candidates = set()
    rendered = set()
    for line in path.read_bytes().splitlines():
        raw, status, body, _ = line.split(b"\t")
        addr = int(raw, 16)
        candidates.add(addr)
        if body and status in (b"complete", b"partial"):
            rendered.add(addr)
    return dict(sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
                candidates=len(candidates), targets=len(targets),
                covered=len(targets & candidates), with_text=len(targets & rendered),
                missing=[hex(ea) for ea in sorted(targets - candidates)])


if __name__ == "__main__":
    import sys
    import tempfile
    output = Path(tempfile.mkdtemp(prefix="pe32-discovery-", dir="target")).resolve()
    for exe in sys.argv[1:]:
        folder = output / Path(exe).parent.name
        folder.mkdir()
        for suffix in ("-fixed", ""):
            image = Path("tests/fixtures/classes/hier-msvc-i686-O2" + suffix + ".exe")
            print(exe, image.name, json.dumps(measure(Path(exe).resolve(), folder, image.resolve())),
                  flush=True)
