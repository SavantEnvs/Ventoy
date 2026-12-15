#!/usr/bin/env bash
# mayhem/build.sh — Ventoy fuzz targets + functional oracle.
#
# Upstream has no host build system (each dir's build.sh cross-compiles with musl/dietlibc for four
# arches), so the host-side userland sources are compiled directly, as upstream's build.sh does.
#   fuzz_biso_iso       BabyISO ISO9660 parser (VtoyTool/BabyISO, used by `vtoytool vtoydm`)
#   fuzz_vtoyfat        `vtoycli fat` (vtoycli/vtoyfat.c + fat_io_lib)
#   fuzz_vtoygpt        `vtoycli gpt -d/-f` (vtoycli/vtoygpt.c)
#   fuzz_plugson_json   Plugson's JSON parser (Plugson/src/Core/ventoy_json.c)
#   fuzz_partresize     `vtoycli partresize -s/-t` (vtoycli/partresize.c + fat_io_lib write path)
#   fuzz_vtoykmod       `vtoytool vtoykmod -u` (VtoyTool/vtoykmod.c, kernel-module ELF patching)
#   fuzz_plugson_api    Plugson's ventoy.json loader, POST /vtoy/json API handlers and config writer
#                       (Plugson/src/Web/ventoy_http.c, #included; civetweb mocked)
#   fuzz_vtoy_fuse_iso  vtoy_fuse_iso's dmsetup-table parser and ISO sector mapping
#                       (FUSEISO/vtoy_fuse_iso.c, #included; built against a type-only fuse.h)
# The oracle build (normal flags, no sanitizers) produces the real CLIs vtoycli and vtoytool plus a
# small JSON known-answer program, under mayhem/out/test/, for mayhem/test.sh.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:?STANDALONE_FUZZ_MAIN must be set (the base image exports it)}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"           # gitignored (mayhem/.gitignore)
mkdir -p "$OUT/obj" "$OUT/test"

# Vendor code style: ignore implicit-decl/format warnings of upstream code, as upstream's gcc does.
WARN="-w -Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types"
CFLAGS_FUZZ="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -D_FILE_OFFSET_BITS=64 $WARN"

FAT_SRCS=$(ls vtoycli/fat_io_lib/release/*.c | grep -v example.c)
BISO_SRCS="VtoyTool/BabyISO/biso.c VtoyTool/BabyISO/biso_9660.c VtoyTool/BabyISO/biso_dump.c VtoyTool/BabyISO/biso_eltorito.c VtoyTool/BabyISO/biso_joliet.c VtoyTool/BabyISO/biso_list.c VtoyTool/BabyISO/biso_plat_linux.c VtoyTool/BabyISO/biso_rockridge.c VtoyTool/BabyISO/biso_util.c"
PLUG_INC="-IPlugson/src -IPlugson/src/Core -IPlugson/src/Web -IPlugson/src/Include -IPlugson/src/Lib/libhttp/include -IPlugson/src/Lib/fat_io_lib/include -IPlugson/src/Lib/xz-embedded/linux/include -IPlugson/src/Lib/xz-embedded/linux/include/linux -IPlugson/src/Lib/xz-embedded/userspace -IPlugson/src/Lib/fat_io_lib"
PLUG_DEFS="-std=gnu99 -DLINUX -DNDEBUG -DSTATIC=static -DINIT="
PLUG_SRCS="Plugson/src/Core/ventoy_json.c Plugson/src/Core/ventoy_log.c Plugson/src/Core/ventoy_util.c Plugson/src/Core/ventoy_util_linux.c Plugson/src/Lib/xz-embedded/linux/lib/decompress_unxz.c"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/obj/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

# link_fuzzer <name> <sources/flags...>: the libFuzzer binary + its run-once -standalone reproducer.
link_fuzzer() {
  local name="$1"; shift
  $CC $CFLAGS_FUZZ $LIB_FUZZING_ENGINE "$@" "$OUT/obj/lsan_off.o" -lpthread -lm -o "$SRC/$name"
  $CC $CFLAGS_FUZZ "$@" "$OUT/obj/standalone_main.o" "$OUT/obj/lsan_off.o" -lpthread -lm -o "$SRC/$name-standalone"
}

link_fuzzer fuzz_biso_iso -IVtoyTool/BabyISO mayhem/harnesses/fuzz_biso_iso.c $BISO_SRCS
# fat_io_lib's fat_list_entry() is container_of() applied before the NULL check (_allocate_file),
# which UBSan's `null` check reports on every file open. Relax ONLY that check, only for fat_io_lib
# (a real NULL dereference still faults under ASan); everything else stays halting. (`object-size`, the other
# type-check reporting that expression, is relaxed with it.)
FAT_OBJS=""
for f in $FAT_SRCS; do
  o="$OUT/obj/fat_$(basename "$f" .c).o"
  $CC $CFLAGS_FUZZ -fsanitize=fuzzer-no-link -fno-sanitize=null,object-size -Ivtoycli/fat_io_lib/include -c "$f" -o "$o"
  FAT_OBJS="$FAT_OBJS $o"
done
link_fuzzer fuzz_vtoyfat -Ivtoycli -Ivtoycli/fat_io_lib/include mayhem/harnesses/fuzz_vtoyfat.c vtoycli/vtoyfat.c $FAT_OBJS
# partresize.c uses helpers from vtoycli.c (get_disk_size_in_byte, ventoy_gen_preudo_uuid); link it
# with its main() renamed so the fuzzer driver owns main.
link_fuzzer fuzz_partresize -Dmain=vtoycli_original_main -Ivtoycli -Ivtoycli/fat_io_lib/include mayhem/harnesses/fuzz_partresize.c vtoycli/vtoycli.c vtoycli/partresize.c vtoycli/vtoyfat.c vtoycli/vtoygpt.c vtoycli/crc32.c $FAT_OBJS
link_fuzzer fuzz_vtoykmod -DVTOY_X86_64 -DBUILD_VTOY_TOOL -IVtoyTool mayhem/harnesses/fuzz_vtoykmod.c VtoyTool/vtoykmod.c
link_fuzzer fuzz_vtoygpt -Ivtoycli mayhem/harnesses/fuzz_vtoygpt.c vtoycli/vtoygpt.c vtoycli/crc32.c
link_fuzzer fuzz_plugson_json $PLUG_INC $PLUG_DEFS mayhem/harnesses/fuzz_plugson_json.c $PLUG_SRCS
link_fuzzer fuzz_plugson_api $PLUG_INC $PLUG_DEFS mayhem/harnesses/fuzz_plugson_api.c $PLUG_SRCS Plugson/src/Core/ventoy_utf.c
link_fuzzer fuzz_vtoy_fuse_iso -Imayhem/harnesses/fuse_stub mayhem/harnesses/fuzz_vtoy_fuse_iso.c

# Oracle build: the real CLIs with normal flags (no sanitizers), as upstream builds them.
TFLAGS="-O2 -D_FILE_OFFSET_BITS=64 $WARN $COVERAGE_FLAGS"
$CC $TFLAGS -Ivtoycli -Ivtoycli/fat_io_lib/include vtoycli/vtoycli.c vtoycli/vtoyfat.c vtoycli/vtoygpt.c vtoycli/crc32.c vtoycli/partresize.c $FAT_SRCS -o "$OUT/test/vtoycli"
$CC $TFLAGS -DVTOY_X86_64 -DBUILD_VTOY_TOOL -IVtoyTool/BabyISO VtoyTool/*.c $BISO_SRCS -o "$OUT/test/vtoytool"
$CC $TFLAGS $PLUG_INC $PLUG_DEFS mayhem/test/json_kat.c $PLUG_SRCS -lpthread -o "$OUT/test/json_kat"
echo "build.sh: done"
