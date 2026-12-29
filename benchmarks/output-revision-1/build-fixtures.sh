#!/bin/sh
# Build the optional Linux, Darwin and bare-metal inputs. No sample runs.
# Usage from the project root: sh benchmarks/output-revision-1/build-fixtures.sh DIR
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=$1
mkdir -p "$out"
: "${CC:=gcc}" "${CXX:=g++}" "${CLANG:=clang}" "${CLANGXX:=clang++}"
if [ -z "${LLD:-}" ]; then
    host=$(rustc -vV | sed -n 's/^host: //p')
    LLD="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
fi
test -x "$LLD" || { echo 'Set LLD to an absolute lld or rust-lld path' >&2; exit 1; }

for mode in ipa-ra no-ipa-ra; do
    "$CC" -O2 "-f$mode" -o "$out/calls-$mode" "$src/calls.c"
done
for level in 1 2 3 s; do
    for mode in ipa-ra no-ipa-ra; do
        "$CC" "-O$level" "-f$mode" -U_FORTIFY_SOURCE -o "$out/gcc-$mode-O$level" "$src/calls.c"
    done
    "$CLANG" "-O$level" -U_FORTIFY_SOURCE -o "$out/clang-O$level" "$src/calls.c"
done
for level in 0 1 2 3 s; do
    "$CC" "-O$level" -fno-ipa-ra -shared -fPIC -o "$out/pairs-$level.so" "$src/calls.c"
done
for level in 1 2 3 s z; do
    "$CC" "-O$level" -shared -fPIC -o "$out/integer-gcc-O$level.so" "$src/integer.c"
    "$CLANG" "-O$level" -shared -fPIC -o "$out/integer-clang-O$level.so" "$src/integer.c"
done
"$CC" -O1 -fno-tree-vectorize -fstack-protector-strong -o "$out/tables" "$src/tables.c"
"$CXX" -O2 -fno-exceptions -static-libstdc++ -static-libgcc \
    -Wl,--exclude-libs,ALL,-z,pack-relative-relocs -o "$out/gauge-elf" "$src/classes.cpp"
strip -s -o "$out/gauge-stripped" "$out/gauge-elf"

"$CLANG" -target armv7a-linux-gnueabi -mthumb -c "$src/thumb.S" -o "$out/thumb.o"
"$LLD" -flavor gnu -m armelf_linux_eabi -pie --entry=set_path -o "$out/thumb" "$out/thumb.o"
"$LLD" -flavor gnu -m armelf_linux_eabi -pie --entry=set_path -s -o "$out/thumb-stripped" "$out/thumb.o"
arm_target=armv7a-linux-androideabi21
"$CLANG" -target "$arm_target" -mthumb -O2 -fPIC -c "$src/path-imports.c" -o "$out/imports.o"
"$LLD" -flavor gnu -m armelf_linux_eabi -shared -soname libexample.so -o "$out/libexample.so" "$out/imports.o"
for level in 0 1 2 3 s z; do
    "$CLANG" -target "$arm_target" -mthumb "-O$level" -fPIE -fno-stack-protector -c "$src/path.c" -o "$out/path.o"
    "$LLD" -flavor gnu -m armelf_linux_eabi -pie --entry=make_path -o "$out/path-O$level" "$out/path.o" "$out/libexample.so"
    "$LLD" -flavor gnu -m armelf_linux_eabi -pie --entry=make_path -s -o "$out/path-O$level-stripped" "$out/path.o" "$out/libexample.so"
done
"$CLANG" -target armv7a-none-eabi -c "$src/mixed.S" -o "$out/mixed.o"
"$LLD" -flavor gnu -m armelf -Ttext=0x20040000 --entry=reset --oformat=binary \
    -o "$out/mixed.bin" "$out/mixed.o"

for cpu in arm aarch64; do
    case "$cpu" in
        arm) triple=armv7a-linux-androideabi21; abi=armelf_linux_eabi; mode=-mthumb ;;
        aarch64) triple=aarch64-linux-android21; abi=aarch64linux; mode= ;;
    esac
    "$CLANGXX" -target "$triple" $mode -O2 -fPIC -fvisibility=hidden -fno-exceptions \
        -DZW_FREESTANDING -c "$src/../../tests/fixtures/classes/hier.cpp" -o "$out/hier-$cpu.o"
    "$LLD" -flavor gnu -m "$abi" -shared --pack-dyn-relocs=relr \
        -o "$out/hier-$cpu" "$out/hier-$cpu.o"
    for key in names gauge; do
        case "$key" in
            names) source=names.cpp ;;
            gauge) source=classes.cpp ;;
        esac
        "$CLANGXX" -target "$triple" $mode -O2 -fPIC -fvisibility=hidden -fno-exceptions \
            -DSTANDALONE_RTTI -c "$src/$source" -o "$out/$key-$cpu.o"
        if test "$key" = names; then
            "$LLD" -flavor gnu -m "$abi" -shared -o "$out/names-$cpu" "$out/$key-$cpu.o"
        else
            "$LLD" -flavor gnu -m "$abi" -shared -o "$out/gauge-$cpu-symbols" "$out/$key-$cpu.o"
            "$LLD" -flavor gnu -m "$abi" -shared -s -o "$out/gauge-$cpu-plain" "$out/$key-$cpu.o"
            "$LLD" -flavor gnu -m "$abi" -shared -s --pack-dyn-relocs=android \
                -o "$out/gauge-$cpu-aps2" "$out/$key-$cpu.o"
            "$CLANGXX" -target "$triple" $mode -O2 -fPIC -fvisibility=hidden -fno-exceptions \
                -c "$src/classes.cpp" -o "$out/external-$cpu.o"
            "$LLD" -flavor gnu -m "$abi" -shared -s -o "$out/gauge-$cpu-external" "$out/external-$cpu.o"
            "$LLD" -flavor gnu -m "$abi" -shared -s --pack-dyn-relocs=relr \
                -o "$out/gauge-$cpu" "$out/$key-$cpu.o"
            "$LLD" -flavor gnu -m "$abi" -shared -s --pack-dyn-relocs=relr --use-android-relr-tags \
                -o "$out/gauge-$cpu-android" "$out/$key-$cpu.o"
        fi
    done
done

for cpu in arm64 x86_64; do
    "$CLANGXX" -target "$cpu-apple-macos12" -O2 -fvisibility=hidden -fno-exceptions \
        -c "$src/names.cpp" -o "$out/names-$cpu.o"
    "$LLD" -flavor darwin -arch "$cpu" -dylib -platform_version macos 12.0 12.0 \
        -no_uuid -install_name "target/proof/names-$cpu" -o "$out/names-$cpu" "$out/names-$cpu.o"
    "$CLANG" -target "$cpu-apple-macos12" -c "$src/messages.S" -o "$out/messages-$cpu.o"
    "$LLD" -flavor darwin -arch "$cpu" -dylib -platform_version macos 12.0 12.0 \
        -no_uuid -install_name "target/proof/messages-$cpu" -fixup_chains -undefined dynamic_lookup -o "$out/messages-$cpu" "$out/messages-$cpu.o"
    "$CLANGXX" -target "$cpu-apple-macos12" -O2 -fvisibility=hidden -fno-exceptions \
        -DSTANDALONE_RTTI -c "$src/classes.cpp" -o "$out/gauge-$cpu.o"
    "$LLD" -flavor darwin -arch "$cpu" -dylib -platform_version macos 12.0 12.0 \
        -no_uuid -install_name "target/proof/gauge-$cpu" -x -fixup_chains -o "$out/gauge-$cpu" "$out/gauge-$cpu.o"
done
