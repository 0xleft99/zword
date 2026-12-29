#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build an independent test oracle for Linux x86-64. No downloads or installation.
# Arguments are the two Debian source archives' directory, an unpacked Ubuntu
# Android development sysroot and a new output directory. See README.md.
set -euo pipefail
if (( $# != 3 )); then
    echo "usage: bash build_art_probe.sh ARCHIVES SYSROOT NEW_DIRECTORY" >&2
    exit 2
fi
driver=$(realpath "$(dirname "$0")/art_probe.cc")
archives=$(realpath "$1")
includes=$(realpath "$2/usr/include/android")
libs=$(realpath "$2/usr/lib/x86_64-linux-gnu/android")
mkdir "$3"
out=$(realpath "$3")
(
    cd "$archives"
    sha256sum -c <<'SUMS'
0614a01ac9632c5e898c004da7fc115c57966f17e56e3a32f556557f71deacaf  android-platform-art_14.0.0+r15.orig.tar.xz
daffaaf6a43c0458f611160d882f82a2a19165779ccc119e3fb2185224ee30b0  android-platform-art_14.0.0+r15-4.debian.tar.xz
SUMS
)
mkdir "$out/art" "$out/objects"
cd "$out/art"
for suffix in .orig.tar.xz -4.debian.tar.xz; do
    tar --no-same-owner --no-same-permissions -xJf "$archives/android-platform-art_14.0.0+r15$suffix"
done
while read -r change; do
    patch --batch -p1 < "debian/patches/$change"
done < debian/patches/series
# libstdc++ 13 needs iterator subtraction on a const left operand.
sed -i '/difference_type operator-(const Iterator& rhs) {/s/) {/) const {/' dexlayout/dex_ir.h
python3 tools/generate_operator_out.py libartbase libartbase/arch/instruction_set.h \
    libartbase/base/{allocator,unix_file/fd_file}.h \
    libdexfile/dex/{dex_file,dex_file_layout,dex_instruction,dex_instruction_utils,invoke_type}.h \
    > "$out/operators.cc"

common=(
    -std=gnu++17 -DNDEBUG -fno-exceptions -fno-rtti -ffunction-sections -fdata-sections -O1
    -Wno-invalid-offsetof -Wno-invalid-partial-specialization -Wno-gnu-folding-constant
    -Wno-deprecated-declarations -DART_TARGET -DART_TARGET_LINUX
    -DART_STACK_OVERFLOW_GAP_{arm,arm64,riscv64,x86,x86_64}=8192
    -DART_DEFAULT_COMPACT_DEX_LEVEL=fast -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE=1
    -DART_ENABLE_CODEGEN_x86_64 -D__STDC_FORMAT_MACROS -D__STDC_CONSTANT_MACROS
    -DART_FRAME_SIZE_LIMIT=1736 -DART_USE_READ_BARRIER=1 -DART_READ_BARRIER_TYPE_IS_BAKER=1
    -DART_DEFAULT_GC_TYPE_IS_CMS -DIMT_SIZE=43 -I"$includes" -I"$includes/nativehelper"
    -Idexlayout -Ilibartbase -Ilibartbase/arch -Ilibdexfile -Ilibdexfile/external/include
    -Ilibprofile -Iruntime -Ilibelffile -Ilibartpalette/include -Ilibartservice -Isigchainlib -I.
)
srcs=("$driver" dexlayout/{compact_dex_writer,dexlayout,dex_ir,dex_ir_builder,dex_verify,dex_visualize,dex_writer}.cc)
srcs+=(libartbase/arch/instruction_set.cc libartbase/base/{allocator,arena_allocator,arena_bit_vector,bit_vector,compiler_filter,enums,file_magic,file_utils,hex_dump,logging,malloc_arena_pool,mem_map,mem_map_unix,os_linux,runtime_debug,scoped_arena_allocator,scoped_flock,time_utils,unix_file/fd_file,unix_file/random_access_file_utils,utils,zip_archive}.cc)
srcs+=(libdexfile/dex/{art_dex_file_loader,compact_dex_file,compact_offset_table,descriptors_names,dex_file,dex_file_exception_helpers,dex_file_layout,dex_file_loader,dex_file_tracking_registrar,dex_file_verifier,dex_instruction,modifiers,primitive,signature,standard_dex_file,type_lookup_table,utf}.cc)
srcs+=(libprofile/profile/{profile_compilation_info,profile_boot_info}.cc)
srcs+=(../operators.cc libartpalette/system/palette_fake.cc)
objects=()
for target in "${srcs[@]}"; do
    object="$out/objects/${#objects[@]}.o"
    clang++ "${common[@]}" -c "$target" -o "$object"
    objects+=("$object")
done
clang++ -Wl,--gc-sections -o "$out/art_probe" "${objects[@]}" \
    -Wl,-rpath,"$libs" -L"$libs" -lziparchive -lbase -llog -lz -lpthread -ldl -latomic
echo "Built $out/art_probe"
