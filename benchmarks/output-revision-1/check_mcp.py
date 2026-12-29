"""Exercise the actual stdio transport, including the advertised follow-up call."""
from contextlib import contextmanager
import hashlib
import json
import subprocess
from threading import Timer


def check_views(exe, mcp, work):
    """Check fresh CLI and MCP stores with the same six raw inputs."""
    cases = [
        ("watcom", "dos-com", "0x100", "01d001d8c3",
         ("DOS watcom assumed", "w0 = AX, w1 = DX, w2 = BX", "AX + DX", "+ BX")),
        ("paired-bytes", "dos-com", "0x100", "b05ac0d403c3",
         ("uint16_t sub_100", "__x86_rcl8_high", "count=3", "return ")),
        ("code-copy", "dos-com", "0x100", "2ef3a4c3",
         ("__x86_rep_movsb_cs", "CS", "SI", "ES", "DI")),
        ("zero-page", "6502", "0x8000", "a5102907852060",
         ("*(uint8_t*)0x10 & 7", "*(uint8_t*)0x20 = ", "return ")),
        ("stz", "65c02", "0x8000", "a9016410852060",
         ("*(uint8_t*)0x10 = 0", "*(uint8_t*)0x20 = 1", "return 1")),
        ("movx", "8051", "0x0", "901234e004f022",
         ("0x11234", " = xdata_1234;", "xdata_1234 = ", "+ 1")),
    ]
    root = work / "view-inputs"
    root.mkdir()

    def cli(*arguments):
        p = subprocess.run([exe, *arguments, "--store", work / "view-store"],
                           capture_output=True, timeout=90)
        if p.returncode:
            raise RuntimeError((p.stderr or p.stdout).decode("utf8", "replace")[-1000:])
        return json.loads(p.stdout)

    results = {}
    with session(mcp, work, root, "all") as (tools, call):
        assert {"import_artifact", "apple_firmware", "decompile"} <= {t["name"] for t in tools}
        for name, arch, entry, code, expected in cases:
            raw = root / (name + ".bin")
            raw.write_bytes(bytes.fromhex(code))
            layout = {} if arch == "dos-com" else dict(base=entry, entry=[entry])
            layout_args = ["--base", entry, "--entry", entry] if layout else []
            selection = cli("firmware", "select", raw, "--arch", arch, *layout_args)
            imported = call("import_artifact", {"path": raw.name})
            selected = call("apple_firmware", dict(operation="select", arch=arch,
                                                    binary_id=imported["binary_id"], **layout))
            binary = selection["binary_id"]
            assert selected["binary_id"] == binary
            options = dict(binary_id=binary, address=entry)
            if name == "watcom":
                options["abi"] = "watcom"
                # The hint must survive the server-supplied next call.
                page = call("decompile", dict(options, max_bytes=116))
                assert page["next_call"]["arguments"]["abi"] == "watcom"
                assert call("decompile", page["next_call"]["arguments"])["pseudocode"]
            one = cli("decompile", binary, entry, *(["--abi", "watcom"] if name == "watcom" else []))
            other = call("decompile", options)
            assert one["status"] == other["status"] == "partial", name
            text = one["pseudocode"]
            assert text == other["pseudocode"] and "__opaque" not in text, (name, text)
            assert all(token in text for token in expected), (name, text)
            artifact = one["decompilation"]["artifact_id"]
            assert artifact and artifact == other["decompilation"]["artifact_id"]
            results[name] = dict(arch=arch, input_sha256=hashlib.sha256(raw.read_bytes()).hexdigest(),
                                 same_binary=True, same_as_cli=True, same_artifact=True,
                                 status=one["status"])
    return results


@contextmanager
def session(exe, work, root, selection):
    args = [str(exe), "--store", str(work / "mcp-store"), "--no-local-session",
            "--import-root", str(root), "--call-budget-ms", "30000", "--tools", selection]
    with (work / f"mcp-{selection}.log").open("wb") as log:
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   text=True, encoding="utf8", stderr=log)
        request_id = 0

        def rpc(method, params, notify=False):
            nonlocal request_id
            request_id += 1
            msg = dict(jsonrpc="2.0", method=method, params=params)
            if not notify:
                msg["id"] = request_id
            process.stdin.write(json.dumps(msg) + "\n")
            process.stdin.flush()
            if notify:
                return
            for line in process.stdout:
                row = json.loads(line)
                if row.get("id") == request_id:
                    if "error" in row:
                        raise RuntimeError(str(row["error"])[:400])
                    return row["result"]
            raise RuntimeError("MCP terminated before answering")

        def call(name, arguments):
            msg = rpc("tools/call", dict(name=name, arguments=arguments))
            if msg.get("isError"):
                raise RuntimeError(str(msg)[:400])
            return json.loads(msg["content"][0]["text"])

        # A missing response on stdout must also time out. Closing our
        # local test server unblocks the line reader on either platform.
        watchdog = Timer(120, process.kill)
        watchdog.start()
        try:
            rpc("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                   clientInfo=dict(name="output-regression", version="1")))
            rpc("notifications/initialized", {}, True)
            tools = rpc("tools/list", {})["tools"]
            yield tools, call
        finally:
            watchdog.cancel()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            finally:
                process.stdout.close()


def check(exe, work, image, cli, default):
    with session(exe, work, image.parent, "compact") as (tools, call):
        def decompile(args):
            return call("decompile", args)

        schema = next(t for t in tools if t["name"] == "decompile")["inputSchema"]
        assert "readable_floats" in schema["properties"]
        base = dict(path=str(image), export="scale")
        saved = decompile(base)
        first = decompile(dict(base, readable_floats=True))
        assert first["pseudocode"] == cli["pseudocode"]
        assert saved["pseudocode"] == default["pseudocode"]
        assert first["decompilation"]["prototype_basis"] == "assumed"
        assert first["decompilation"]["artifact_id"] == saved["decompilation"]["artifact_id"]
        args = dict(base, with_evidence=True, readable_floats=True, max_bytes=500)
        lines = []
        for pages in range(1, 21):
            page = decompile(args)
            lines.extend(page["lines"])
            if not page.get("next_offset"):
                break
            args = page["next_call"]["arguments"]
            assert args["readable_floats"] is True
        assert pages > 1 and not page.get("next_offset")
        assert "\n".join(r["text"] for r in lines).strip() == first["pseudocode"].strip()
        seen_literal = False
        for line in lines:
            end = 0
            raw = line["text"].encode("utf8")
            for start, size, kind, *other in line.get("tokens", []):
                assert start >= end and start + size <= len(raw)
                end = start + size
                if raw[start:end] == b"0.45f" and kind == 6:
                    seen_literal = True
        assert seen_literal
        (work / "mcp-lines.json").write_text(json.dumps(lines, indent=2), encoding="utf8")
        return dict(pages=pages, lines=len(lines), tokens_valid=True,
                    same_as_cli=True, same_artifact=True)
