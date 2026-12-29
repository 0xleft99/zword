// Build tiny PE/CLI fixtures with the .NET 8 metadata writer. Only the
// independently generated control assembly is loaded into the runtime.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json;

record struct Clause(string Kind, int Start, int End, int Handler, int After, int Filter = 0);

static class Fixture
{
    static void Build(string directory, bool valid, bool prefixes)
    {
        string id = valid ? "Controls" : "Violations";
        var m = new MetadataBuilder();
        Guid moduleId = valid ? new("919ce37e-aab4-4a5c-a040-888adc584b34")
                              : new("0d468793-f0d1-4a05-a3e8-b27cb7c32172");
        if (prefixes)
        {
            id = valid ? "MemoryControls" : "PrefixViolations";
            moduleId = valid ? new("2606a452-ed2d-4e6c-897f-c34f737477f7")
                             : new("2de4461a-7564-48f0-adfe-f01bce0b0395");
        }
        var il = new BlobBuilder();
        var bodies = new MethodBodyStreamEncoder(il);
        var names = new List<string>();
        StringHandle S(string name) => m.GetOrAddString(name);
        m.AddModule(0, S(id + ".dll"), m.GetOrAddGuid(moduleId), default, default);
        m.AddAssembly(S(id), new Version(1, 0, 0, 0), default, default, default, default);
        var runtime = m.AddAssemblyReference(S("System.Runtime"), new Version(8, 0, 0, 0),
            default, m.GetOrAddBlob(Convert.FromHexString("B03F5F7F11D50A3A")), default, default);
        var obj = m.AddTypeReference(runtime, S("System"), S("Object"));
        var exception = m.AddTypeReference(runtime, S("System"), S("Exception"));
        var fields = MetadataTokens.FieldDefinitionHandle(1);
        var methods = MetadataTokens.MethodDefinitionHandle(1);
        m.AddTypeDefinition(TypeAttributes.NotPublic, default, S("<Module>"), default, fields, methods);
        m.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed,
            default, S("Tests"), obj, fields, methods);
        var signature = m.GetOrAddBlob(new byte[] { 0, 0, 1 }); // static void ()

        void Add(string name, string hex, params Clause[] clauses)
        {
            byte[] bytes = Convert.FromHexString(hex.Replace(" ", ""));
            var body = bodies.AddMethodBody(bytes.Length, 8, clauses.Length,
                names.Count % 2 == 0, default, MethodBodyAttributes.None);
            var writer = new BlobWriter(body.Instructions);
            writer.WriteBytes(bytes);
            foreach (var c in clauses)
            {
                var kind = Enum.Parse<ExceptionRegionKind>(c.Kind);
                body.ExceptionRegions.Add(kind, c.Start, c.End - c.Start, c.Handler,
                    c.After - c.Handler, kind == ExceptionRegionKind.Catch ? exception : default,
                    c.Filter);
            }
            m.AddMethodDefinition(MethodAttributes.Public | MethodAttributes.Static,
                MethodImplAttributes.IL, S(name), signature, body.Offset,
                MetadataTokens.ParameterHandle(1));
            names.Add(name);
        }
        var caught = new Clause("Catch", 0, 3, 3, 6);
        var cleanup = new Clause("Finally", 0, 3, 3, 5);
        var filter = new Clause("Filter", 0, 3, 7, 10, 3);
        if (prefixes && valid)
        {
            foreach (string align in new[] { "01", "02", "04" })
            {
                string unaligned = "fe12" + align;
                Add("LoadStore" + align,
                    $"1a fe0f 25 17 {unaligned} fe13 54 fe13 {unaligned} 4a 26 2a");
                Add("Blocks" + align,
                    $"1e fe0f 25 16 1e fe13 {unaligned} fe18 25 1a 58 1a {unaligned} fe13 fe17 2a");
            }
            Add("OnlyVolatile", "1a fe0f 25 17 fe13 54 fe13 4a 26 2a");
            Add("OnlyUnaligned", "1a fe0f 25 17 fe1201 54 fe1202 4a 26 2a");
        }
        else if (prefixes)
        {
            // PEReader decodes the instruction bytes. These methods are never executed.
            Add("NonVirtualTarget", "fe16 01000001 28 01000006 2a");
            Add("NonVirtualPointer", "fe16 01000001 fe06 01000006 26 2a");
            Add("NonCall", "fe16 01000001 00 2a");
            Add("BadAlignment", "1a fe0f fe1203 4a 26 2a");
            Add("ZeroAlignment", "1a fe0f fe1200 4a 26 2a");
            Add("MisplacedVolatile", "fe13 17 26 2a");
            Add("MisplacedReadonly", "fe1e 17 26 2a");
            Add("MisplacedUnaligned", "fe1202 00 2a");
            Add("MissingTarget", "fe13");
            Add("ReadUnderflow", "fe13 4a 26 2a");
            Add("CopyUnderflow", "fe1201 fe17 2a");
            Add("IntoSecondPrefix", "1a fe0f 2b02 fe13 fe1202 4a 26 2a");
        }
        else if (valid)
        {
            Add("Plain", "00 2a");
            Add("LeaveClears", "16 de00 2a");
            Add("Finally", "00 de02 00 dc 2a", cleanup);
            Add("Fault", "00 de02 00 dc 2a", cleanup with { Kind = "Fault" });
            Add("Catch", "00 de03 26 de00 2a", caught);
            Add("ThrowCaught", "14 7a 26 de00 2a", new Clause("Catch", 0, 2, 2, 5));
            Add("Rethrow", "00 de03 26 fe1a 2a", caught);
            Add("Filter", "00 de07 26 17 fe11 26 de00 2a", filter);
            Add("FilterRethrow", "00 de07 26 17 fe11 26 fe1a 2a", filter);
            Add("NestedFinally", "00 de04 00 dc 00 dc 2a", cleanup,
                new Clause("Finally", 0, 5, 5, 7));
            Add("EnterTryAtStart", "2b00 00 de01 dc 2a", new Clause("Finally", 2, 5, 5, 6));
            Add("FallIntoTry", "00 00 de01 dc 2a", new Clause("Finally", 1, 4, 4, 5));
            Add("Allocate", "1a fe0f 26 2a");
            Add("InsideTry", "1a fe0f 26 de01 dc 2a", new Clause("Finally", 0, 6, 6, 7));
            Add("SeveralEnds", "00 de05 16 2c01 dc dc 2a", new Clause("Finally", 0, 3, 3, 8));
        }
        else
        {
            Add("OrphanRethrow", "fe1a");
            Add("OrphanEndFinally", "dc");
            Add("OrphanEndFilter", "17 fe11");
            Add("AllocationWithExtraStack", "16 17 fe0f 26 26 2a");
            Add("ReturnInTry", "2a 26 de00 2a", new Clause("Catch", 0, 1, 1, 4));
            Add("ReturnInHandler", "00 de02 26 2a 2a", caught with { After = 5 });
            Add("RethrowInsideTry", "00 fe1a 26 de00 2a", caught);
            Add("BranchOutOfTry", "00 2b02 00 dc 2a", cleanup);
            Add("BranchIntoHandler", "00 2b00 00 dc 2a", cleanup);
            Add("BranchIntoTryBody", "2b01 00 00 de01 dc 2a", new Clause("Finally", 2, 6, 6, 7));
            Add("LeaveFinally", "00 de02 de00 2a", cleanup);
            Add("LeaveIntoHandler", "00 de00 00 dc 2a", cleanup);
            Add("FallIntoHandler", "00 dc", new Clause("Finally", 0, 1, 1, 2));
            Add("FallOutOfTry", "00 2a dc", new Clause("Finally", 0, 1, 2, 3));
            Add("NonemptyTryEntry", "16 26 de01 dc 2a", new Clause("Finally", 1, 4, 4, 5));
            Add("MisplacedEndFinally", "00 de02 26 dc 2a", caught with { After = 5 });
            Add("FilterExtraStack", "00 de06 17 fe11 26 de00 2a",
                new Clause("Filter", 0, 3, 6, 9, 3));
            Add("FilterExitMissing", "00 de07 26 00 2bfe 26 de00 2a", filter);
            Add("FilterExitEarly", "00 de08 26 17 fe11 00 26 de00 2a",
                new Clause("Filter", 0, 3, 8, 11, 3));
            Add("CatchAllocation", "00 de07 26 17 fe0f 26 de00 2a", caught with { After = 10 });
            Add("Overlap", "00 de02 00 dc 2a", cleanup with { End = 4 });
        }
        var pe = new ManagedPEBuilder(new PEHeaderBuilder(
            imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
            new MetadataRootBuilder(m), il, deterministicIdProvider: _ => new BlobContentId(moduleId, 1));
        var output = new BlobBuilder();
        pe.Serialize(output);
        byte[] image = output.ToArray();
        File.WriteAllBytes(Path.Combine(directory, id + ".dll"), image);
        using var reader = new PEReader(new MemoryStream(image));
        var metadata = reader.GetMetadataReader();
        var rows = metadata.MethodDefinitions.Select(handle =>
        {
            var def = metadata.GetMethodDefinition(handle);
            var data = reader.GetMethodBody(def.RelativeVirtualAddress);
            return new {
                token = MetadataTokens.GetToken(handle), name = metadata.GetString(def.Name),
                hex = Convert.ToHexString(data.GetILBytes()!).ToLowerInvariant(),
                regions = data.ExceptionRegions.Select(e => new {
                    kind = e.Kind.ToString().ToLowerInvariant(), start = e.TryOffset,
                    length = e.TryLength, handler = e.HandlerOffset, size = e.HandlerLength,
                    filter = e.FilterOffset, exception = MetadataTokens.GetToken(e.CatchType)
                }).ToArray()
            };
        }).ToArray();
        if (!rows.Select(r => r.name).SequenceEqual(names)) throw new Exception("method inventory");
        if (valid)
        {
            var type = Assembly.Load(image).GetType("Tests")!;
            foreach (string name in names)
            {
                Console.WriteLine(name);
                type.GetMethod(name)!.Invoke(null, null);
            }
        }
        File.WriteAllText(Path.Combine(directory, id + ".json"), JsonSerializer.Serialize(rows));
    }

    public static void Main(string[] args)
    {
        bool prefixes = args.Length == 2 && args[1] == "prefixes";
        Build(args[0], false, prefixes);
        Build(args[0], true, prefixes);
    }
}
