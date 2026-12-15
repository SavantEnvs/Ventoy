#!/usr/bin/env bash
# mayhem/test.sh — known-answer tests for the Ventoy userland tools that the fuzz targets cover.
# Runs the real CLIs mayhem/build.sh built with normal flags (mayhem/out/test/) on committed fixtures
# (mayhem/test/fixtures/, made with genisoimage, mkfs.vfat+mtools and sgdisk) and checks their output.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/mayhem/out/test"
F="$SRC/mayhem/test/fixtures"
for b in vtoycli vtoytool json_kat; do
  [ -x "$T/$b" ] || { echo "missing $T/$b — run mayhem/build.sh first" >&2; emit_ctrf ventoy-kat 0 1; exit 1; }
done
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

passed=0 failed=0
# check <name> <expected stdout> <command...>: stdout must equal the expected text exactly.
check() {
  local name="$1" want="$2"; shift 2
  local got
  got="$("$@" 2>/dev/null)"
  if [ "$got" == "$want" ]; then
    passed=$((passed + 1)); echo "PASS $name"
  else
    failed=$((failed + 1)); echo "FAIL $name"; echo "  want: $(printf '%q' "$want")"; echo "  got:  $(printf '%q' "$got")"
  fi
}
# check_rc <name> <expected exit code> <command...>
check_rc() {
  local name="$1" want="$2"; shift 2
  "$@" >/dev/null 2>&1; local rc=$?
  if [ "$rc" -eq "$want" ]; then passed=$((passed + 1)); echo "PASS $name"
  else failed=$((failed + 1)); echo "FAIL $name (rc=$rc, want $want)"; fi
}

# vtoycli fat: Ventoy version from /grub/grub.cfg; -s: secure boot iff /EFI/BOOT/grubx64_real.efi.
check fat_version_quoted "1.0.99" "$T/vtoycli" fat "$F/fat.img"
check fat_version_bare "1.0.42" "$T/vtoycli" fat "$F/fat_nosb.img"
check_rc fat_secureboot_on 0 "$T/vtoycli" fat -s "$F/fat.img"
check_rc fat_secureboot_off 1 "$T/vtoycli" fat -s "$F/fat_nosb.img"

# vtoycli gpt -d: header and partition entries decoded from the image.
gpt_out="$("$T/vtoycli" gpt -d "$F/gpt.img" 2>/dev/null)"
check gpt_header "Length:92
DiskGuid: 11111111-2222-3333-44-44-55-55-55-55-55-55
PartTblStartLBA:2
PartTblTotNum:128" \
  bash -c 'printf "%s\n" "$1" | grep -E "^(Length|PartTblStartLBA|PartTblTotNum|DiskGuid):"' _ "$gpt_out"
check gpt_parts "StartLBA:64
LastLBA:1000
Name:Ventoy
StartLBA:1001
LastLBA:1900
Name:VTOYEFI" bash -c 'printf "%s\n" "$1" | grep -E "^(StartLBA|LastLBA|Name):"' _ "$gpt_out"
check gpt_crc "Head CRC Check SUCCESS [fa8aec02] [fa8aec02]
Part Table CRC Check SUCCESS [7fd04f1c] [7fd04f1c]" bash -c 'printf "%s\n" "$1" | grep "CRC Check"' _ "$gpt_out"

# vtoycli gpt -f: sets the VTOYEFI partition attribute and rewrites both header CRCs.
cp "$F/gpt.img" "$W/gpt.img"
"$T/vtoycli" gpt -f "$W/gpt.img" >/dev/null 2>&1
fixed="$("$T/vtoycli" gpt -d "$W/gpt.img" 2>/dev/null)"
check gpt_fix_attr "Attr:0x0
Attr:0x8000000000000000" bash -c 'printf "%s\n" "$1" | grep "^Attr:"' _ "$fixed"
check gpt_fix_crc_valid "2" bash -c 'printf "%s\n" "$1" | grep -c "CRC Check SUCCESS"' _ "$fixed"

# vtoycli partresize -s: replaces the shim with the real grub EFI files, so the FAT no longer
# reports secure boot, and /EFI/BOOT/BOOTX64.EFI now holds the old grubx64_real.efi contents.
cp "$F/fat_sb.img" "$W/sb.img"
check_rc partresize_before_sb 0 "$T/vtoycli" fat -s "$W/sb.img"
check partresize_swap "Open ventoy efi file
ventoy x64 efi file size 12 ...
Open bootx64 efi file
Open ventoy ia32 efi file
ventoy efi file size 9 ...
Open bootia32 efi file" bash -c '"$1" partresize -s "$2" 0 | sed "s/ 0x[0-9a-f]*$//"' _ "$T/vtoycli" "$W/sb.img"
check_rc partresize_after_sb 1 "$T/vtoycli" fat -s "$W/sb.img"
check partresize_bootx64 "1" bash -c 'grep -c "REAL-GRUBX64" "$1"' _ "$W/sb.img"

# vtoytool vtoykmod -u: old module gets the new module's vermagic and matching __versions CRCs.
cp "$F/test_5_10.ko" "$W/old.ko"
"$T/vtoytool" vtoykmod -u 6 3 "$W/old.ko" "$F/test_6_3.ko" >/dev/null 2>&1
check kmod_vermagic "1" bash -c 'grep -ac "vermagic=6.3.0 SMP preempt" "$1"' _ "$W/old.ko"
check kmod_crc " 12345678 00000000 75646f6d" od -An -tx4 -j $((0x3e0)) -N12 "$W/old.ko"

# vtoytool vtoydm -i: volume label and file tree of an ISO, read through the chunk map.
cp "$F/test.iso" "$W/test.iso"
check iso_tree "VENTOY_ISO_LABEL VTOYTEST
|-- boot 29 0
    |-- grub 30 0
        |-- grub.cfg 37 36
|-- docs 31 0
    |-- README.txt 38 13" "$T/vtoytool" vtoydm -i -f "$F/test.map" -d "$W/test.iso"

# Plugson JSON parser known answers.
check json_kat "method=save_control
index=42
enable=1
control_items=2
path=/ISO/\\u4e2d.iso" "$T/json_kat"
check json_reject "parse=failed" "$T/json_kat" '{"method": "x",'

emit_ctrf ventoy-kat "$passed" "$failed"
