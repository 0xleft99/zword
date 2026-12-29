"""Reuse the repository's PEReader + Reflection.Emit oracle on local .NET inputs."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from fixtures import HERE, build, digest, dotnet

ORACLE = HERE.parent / "replay/cil-newtonsoft/Oracle.cs"


def local_runtime_files(runtime):
    manifest = runtime / "Microsoft.NETCore.App.deps.json"
    deps = json.loads(manifest.read_text(encoding="utf-8-sig"))
    target = deps["targets"][deps["runtimeTarget"]["name"]]
    names = sorted(name for library in target.values() for name in library.get("runtime", {}))
    if not names or any(Path(n).name != n or not n.endswith(".dll") for n in names):
        raise ValueError("expected managed runtime assembly filenames")
    return [runtime / name for name in names]


def generate(output, files, runtime=None):
    output.mkdir(exist_ok=False)
    with TemporaryDirectory() as scratch:
        work = Path(scratch)
        tool = build(work, "Oracle", [ORACLE], implicit_usings=True)
        report = dict(dotnet_sdk=dotnet(work, "--version").strip(),
                      oracle_sha256=digest(ORACLE), assemblies={})
        if runtime is not None:
            report["runtime_version"] = runtime.name
            report["deps_sha256"] = digest(runtime / "Microsoft.NETCore.App.deps.json")
        for file in files:
            key = digest(file)
            reference = output / (key + ".json")
            if reference.exists():
                raise ValueError("duplicate assembly")
            dotnet(work, tool, file.resolve(), reference)
            print(file.name, key, reference.stat().st_size, flush=True)
            report["assemblies"][key] = dict(name=file.name, manifest_sha256=digest(reference))
        (output / "index.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output", type=Path)
    ap.add_argument("assemblies", type=Path, nargs="*")
    ap.add_argument("--runtime", type=Path, help="index the installed Microsoft.NETCore.App version directory")
    args = ap.parse_args()
    if bool(args.assemblies) == bool(args.runtime):
        ap.error("specify either individual assemblies or --runtime")
    generate(args.output.resolve(), args.assemblies or local_runtime_files(args.runtime), args.runtime)
