// SPDX-License-Identifier: Apache-2.0
// Test-only host adapter to ART 14. Use only with the compiled test inputs.
// Ask the upstream writer for a container so it runs its IR comparison.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "base/logging.h"
#include "base/mem_map.h"
#include "dex/art_dex_file_loader.h"
#include "dex/class_accessor-inl.h"
#include "dex/code_item_accessors-inl.h"
#include "dex_container.h"
#include "dexlayout.h"

[[noreturn]] static void fail(const char* message) {
    std::fprintf(stderr, "%s\n", message);
    std::exit(1);
}

int main(int argc, char** argv) {
    if (argc != 3) fail("usage: art_probe INPUT.dex NEW_DIRECTORY");
    art::InitLogging(argv, fail);
    art::MemMap::Init();
    std::string problem;
    art::ArtDexFileLoader source(argv[1]);
    std::vector<std::unique_ptr<const art::DexFile>> files;
    if (!source.Open(true, true, &problem, &files)) fail(problem.c_str());
    if (files.size() != 1) fail("expected one input DEX");

    art::Options options;
    options.compact_dex_level_ = art::CompactDexLevel::kCompactDexLevelFast;
    options.verify_output_ = true;
    options.update_checksum_ = true;
    art::DexLayout writer(options, nullptr, stderr, nullptr);
    std::unique_ptr<art::DexContainer> output;
    if (!writer.ProcessDexFile(argv[1], files[0].get(), 0, &output, &problem)) {
        fail(problem.c_str());
    }
    auto* main = output->GetMainSection();
    auto* data = output->GetDataSection();
    auto view = std::make_shared<art::DexLoaderContainer>(
        main->Begin(), main->End(), data->Begin(), data->End());
    art::ArtDexFileLoader reader(view, "compact");
    // ART uses an input/output IR comparison for compact files. Its
    // standard DEX verifier cannot verify the compact representation.
    const auto compact = reader.Open(0, nullptr, false, false, &problem);
    if (!compact) fail(problem.c_str());
    if (!compact->IsCompactDexFile() || compact->GetHeader().data_off_ != main->Size()) {
        fail("non-contiguous Compact DEX");
    }

    const std::string dest(argv[2]);
    if (!std::filesystem::create_directory(dest)) fail("expected a new directory");
    std::ofstream raw(dest + "/classes.cdex", std::ios::binary);
    for (auto* section : {main, data}) {
        raw.write(reinterpret_cast<const char*>(section->Begin()), section->Size());
    }
    raw.close();
    if (!raw) fail("cannot write Compact DEX");

    std::ofstream refs(dest + "/art.tsv");
    refs << "class_index\tmethod_index\tcode\tinstructions\tunits\tregisters\tins\touts\ttries\tdebug\n";
    for (uint32_t i = 0; i < compact->NumClassDefs(); ++i) {
        const art::ClassAccessor cls(*compact, i);
        for (const auto& method : cls.GetMethods()) {
            refs << i << '\t' << method.GetIndex();
            const auto* code = method.GetCodeItem();
            if (!code) {
                refs << "\t0\t0\t0\t0\t0\t0\t0\t0\n";
                continue;
            }
            const art::CodeItemDebugInfoAccessor item(*compact, code, method.GetIndex());
            const auto physical = [&](const void* address) {
                return main->Size() + (static_cast<const uint8_t*>(address) - data->Begin());
            };
            const auto debug = item.DebugInfoOffset();
            refs << '\t' << physical(code) << '\t' << physical(item.Insns())
                 << '\t' << item.InsnsSizeInCodeUnits() << '\t' << item.RegistersSize()
                 << '\t' << item.InsSize() << '\t' << item.OutsSize() << '\t' << item.TriesSize()
                 << '\t' << (debug == 0 ? 0 : main->Size() + debug) << '\n';
        }
    }
    refs.close();
    if (!refs) fail("cannot write reference metadata");
    return 0;
}
