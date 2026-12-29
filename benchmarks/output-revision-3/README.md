# Native output revisions 3 through 6 · Windows x64

This check builds six small programs and inspects 53 functions. Two separate Rust processes read each function through the public library API and the same private store. The generated PE files are inputs to static analysis. Only the build tools, the Python runner and the native_agent example run.

Run these commands in an x64 Visual Studio developer PowerShell from the repository root. Install the MSVC C/C++ tools, the Windows SDK, Python 3.10+ and the x86_64-pc-windows-msvc Rust toolchain. The script uses only Python's standard library. Keep Python assertions enabled.

```powershell
$env:RUSTUP_TOOLCHAIN = '1.98.1'
cargo build --locked --release --no-default-features --features native --example native_agent
$build = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
$agent = Join-Path $build 'release/examples/native_agent.exe'
python -B -I -X utf8 benchmarks/output-revision-3/quality.py $agent
python -B -I -X utf8 benchmarks/output-revision-3/quality.py $agent --alias-matrix
```

The script exits on a failed assertion. Its JSON gives the function status, size, pinned artifact identity and checks for that function. New compiler versions can change which functions survive linking and how a switch or exception region is encoded. Keep the compiler versions with your results. The addresses come from each linker's map.

| Source | Functions | Checks |
| --- | ---: | --- |
| [probe.c](probe.c) | 18 | Dense, shifted and sparse dispatch, shared arms, signed and unsigned loads, pointer depth, field offsets, SIMD, UTF-8 pointer/length pairs and Windows wide strings |
| [seh.c](seh.c) | 5 | Protected calls, register use before zeroing, execute-handler sentinel, filter, termination callback and seven calls in a separate continuation |
| [cleanup.cpp](cleanup.cpp) | 5 | MSVC cleanup states and catch records, including the same typed catch compiled with FH3 and FH4 |
| [catch.rs](catch.rs) | 3 | Rust unwinding, nested protected regions and continuation evidence |
| [flows.asm](flows.asm) | 22 | Register forwarding, XMM copies, private frame stores, missing inputs, conditional pointers and slots, memory joins, overlapping fields, copied bases and intervening calls |

The indirect-call checks compare pointer alternatives with linker addresses and verify which guard goes with each store. Adjacent fields can be disjoint even with different array indices. Two writes to the same field with different indices must remain possible aliases.

The separate `--alias-matrix` run compiles 204 more functions covering three base/index relationships, four store widths and 17 byte offsets. An independent byte-set calculation checks whether the load must read the earlier or later value, encounters partial overlap, or has a possible alias.

The runner supplies thirteen synthetic exception observations to the example for the SEH filter and the typed C++ catch. It checks the examined records, decision and selected address where applicable. It also tests rejection of three mismatched pins. The ordinary text and static annotation pages must remain byte-for-byte or structurally identical across observations.

The call checks compare instruction addresses and producer targets with the linker map. They also check the argument order, the distinction between a callee read and an unused register, and the absence of a producer when the value is unknown. For FH3 the runner reconstructs the interval, candidate handlers and cleanup order from the separate function tables. For C it cross-checks each scope record against bytes in the image. The Windows x64 assembler `ml64.exe` comes with the MSVC tools.

`handle_any` and `handle_pair` exercise the same import. Both callees clear EDX before calling it. Only `update_pair` reads the original EDX first. The harness requires one input to `update` and two to `update_pair`.

For the three integer switches the runner independently interprets a restricted grammar of the displayed arithmetic. It compares the results with the source expressions for 228,072 selector/operand pairs, including adjacent keys, signed boundaries, wraparound and seeded random values. A syntax change outside this grammar stops the check. The remaining assertions inspect selected facts and relationships, including byte ranges of printed tokens. A pass does not establish whole-function equivalence. A partial result can pass when its particular evidence is correct.

These fixtures and expectations were written for this repository. They require no third-party sample, reference decompiler, external symbols or network access. Temporary build files, maps and analysis stores are removed when the runner exits.
