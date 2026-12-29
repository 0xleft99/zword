"""Produce local .NET 8 inputs without any external package sources."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
SUFFIX = ".exe" if os.name == "nt" else ""


def digest(path):
    value = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def dotnet(root, *args):
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1",
               DOTNET_NOLOGO="1", DOTNET_CLI_HOME=str(root),
               DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
               DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="1",
               NUGET_PACKAGES=str(root / "packages"))
    cp = subprocess.run(["dotnet", *args], cwd=root, env=env, timeout=120,
                        text=True, encoding="utf8", errors="replace", capture_output=True)
    if cp.returncode:
        raise RuntimeError(cp.stdout[-1500:] + cp.stderr[-1500:])
    return cp.stdout


def build(root, name, sources, *, library=False, implicit_usings=False, pointers=False):
    project = root / name
    project.mkdir()
    output = "Library" if library else "Exe"
    (project / (name + ".csproj")).write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <OutputType>{output}</OutputType>
    <ImplicitUsings>{"enable" if implicit_usings else "disable"}</ImplicitUsings>
    <UseSharedCompilation>false</UseSharedCompilation>{"<AllowUnsafeBlocks>true</AllowUnsafeBlocks>" if pointers else ""}
    <Nullable>enable</Nullable>
    <NuGetAudit>false</NuGetAudit>
    <DebugType>none</DebugType>
    <Deterministic>true</Deterministic>
    <ImportDirectoryBuildProps>false</ImportDirectoryBuildProps>
    <ImportDirectoryBuildTargets>false</ImportDirectoryBuildTargets>
  </PropertyGroup>
</Project>
""", encoding="ascii")
    (project / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="ascii")
    for path in sources:
        shutil.copyfile(path, project / path.name)
    dotnet(project, "build", "-c", "Release", "--disable-build-servers",
           "-p:ImportDirectoryBuildProps=false", "-p:ImportDirectoryBuildTargets=false")
    return project / "bin/Release/net8.0" / (name + ".dll")


def generate(root):
    samples = root / "samples"
    samples.mkdir()
    writer = build(root, "Writer", [HERE / "Fixture.cs"])
    ran = dotnet(root, writer, samples).strip().splitlines()
    rows = {}
    for name in ("Controls", "Violations"):
        rows[name] = json.loads((samples / (name + ".json")).read_text(encoding="utf8"))
    assert ran == [r["name"] for r in rows["Controls"]]
    return rows


def generate_prefixes(root):
    samples = root / "samples"
    samples.mkdir()
    writer = build(root, "Writer", [HERE / "Fixture.cs"])
    ran = dotnet(root, writer, samples, "prefixes").strip().splitlines()
    rows = json.loads((samples / "MemoryControls.json").read_text(encoding="utf8"))
    if ran != [r["name"] for r in rows]:
        raise ValueError("missing memory control execution")
    source = build(root, "PrefixCases", [HERE / "PrefixCases.cs"])
    runtime = dotnet(root, source)
    shutil.copyfile(source, samples / source.name)
    (samples / "runtime.csv").write_text(runtime, encoding="ascii")
    from runtime_oracle import generate as index
    index(samples / "oracle", sorted(samples.glob("*.dll")))
    return samples


def generate_pointers(root):
    samples = root / "samples"
    samples.mkdir()
    compiler = build(root, "PointerCases", [HERE / "PointerCases.cs"], pointers=True)
    runtime = dotnet(root, compiler)
    shutil.copyfile(compiler, samples / compiler.name)
    (samples / "pointers.csv").write_text(runtime, encoding="ascii")
    from runtime_oracle import generate as index
    index(samples / "oracle", sorted(samples.glob("*.dll")))
    return samples


if __name__ == "__main__":
    import sys
    root = Path(sys.argv[1]).resolve()
    root.mkdir()
    if len(sys.argv) == 3 and sys.argv[2] == "--pointers":
        generate_pointers(root)
        sys.exit(0)
    if len(sys.argv) == 3 and sys.argv[2] == "--prefixes":
        generate_prefixes(root)
        sys.exit(0)
    for name, rows in generate(root).items():
        print(name, len(rows), digest(root / "samples" / (name + ".dll")))
