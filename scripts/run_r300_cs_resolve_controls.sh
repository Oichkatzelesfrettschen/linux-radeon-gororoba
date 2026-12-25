#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Calibration for pitches a stream leaves unwritten and for the AA resolve
# bounds, over streams assembled here from raw packet words.
#
# The pitch registers keep their values between submissions, and their fields
# hold up to 16382 pixels.  The resolve reads color buffer 0 and writes the
# resolve buffer, so both bounds follow every register that feeds them.
#
# Usage: run_r300_cs_resolve_controls.sh <replay-tool> <workdir>
#
# Exit 0 when every control holds, 1 when one does not.

set -eu

tool="$1"
work="$2"
failures=0
mkdir -p "${work}"

# One row at pitch 16 * cpp 4 takes 64 bytes; the scissor below admits 2 rows.
bundle="${work}/bundle.txt"
cat > "${bundle}" <<'BUNDLE'
family rs480
bo 0 role=color size=128 read_domains=0x0 write_domain=0x2
bo 1 role=resolve size=128 read_domains=0x0 write_domain=0x2
bo 2 role=depth size=128 read_domains=0x0 write_domain=0x2
BUNDLE

# assemble <out> <item>...: an item is reg=value, reg=value@object for a
# register with a relocation, or "draw" for one immediate draw.
assemble() {
    "${PYTHON:-python3}" - "$@" <<'PY'
import struct, sys
out, items = sys.argv[1], sys.argv[2:]
words = []
for item in items:
    if item == "draw":
        words.extend([(3 << 30) | (1 << 16) | (0x35 << 8), 0x00010030, 0])
        continue
    reg, _, rest = item.partition("=")
    value, _, slot = rest.partition("@")
    words.extend([int(reg, 0) >> 2, int(value, 0) & 0xffffffff])
    if slot:
        words.extend([(3 << 30) | (0x10 << 8), int(slot) * 4])
open(out, "wb").write(struct.pack("<%dI" % len(words), *words))
PY
}

expect() {
    want="$1"
    label="$2"
    reason="$3"
    ib="$4"
    shift 4
    out=$("${tool}" "$@" "${bundle}" "${ib}" 2>&1) && rc=0 || rc=$?
    case "${rc}" in
        0) got=accept ;;
        1) got=reject ;;
        *) got="error(${rc})" ;;
    esac
    if [ "${got}" = "${want}" ] && { [ -z "${reason}" ] ||
            printf '%s\n' "${out}" | grep -qF -- "${reason}"; }; then
        printf '  %-56s %s\n' "${label}" "${got}"
    else
        printf '  %-56s %s, %s expected%s\n' "${label}" "${got}" "${want}" \
            "${reason:+ with '${reason}'}"
        printf '%s\n' "${out}" | sed 's/^/      /'
        failures=$((failures + 1))
    fi
}

# Two rows, one color buffer, one vertex, depth off.
rows2=0x43E4=$((1441 << 13))
rows4=0x43E4=$((1443 << 13))
base="${rows2} 0x4F00=0 0x4E00=0 0x20B4=1"
color_on=0x4E0C=0xF
color_off="0x4E0C=0 0x4E04=0 0x4F1C=0"
color="0x4E38=0x00C00010 0x4E28=0@0"
wide_color="0x4E38=0x00E00010"
resolve="0x4E84=16 0x4E80=0@1 0x4E88=1"
max2=$((16384 * 4 * 2))

echo "pitch left unwritten:"
# shellcheck disable=SC2086
assemble "${work}/cb.bin" ${base} ${color_on} 0x4E28=0@0 draw
expect reject "color, object for pitch 8192" "buffer too small for color buffer 0" \
    "${work}/cb.bin" --set-bo-size 0=$((8192 * 16 * 2))
expect accept "color, object for the largest pitch" "" "${work}/cb.bin" \
    --set-bo-size 0=$((max2 * 4))
# shellcheck disable=SC2086
assemble "${work}/zb.bin" ${base} ${color_off} 0x4F00=2 0x4F10=2 0x4F20=0@2 draw
expect reject "depth, object for pitch 8192" "buffer too small for z buffer" \
    "${work}/zb.bin" --set-bo-size 2=$((8192 * 4 * 2))
expect accept "depth, object for the largest pitch" "" "${work}/zb.bin" \
    --set-bo-size "2=${max2}"
# shellcheck disable=SC2086
assemble "${work}/aa.bin" ${base} ${color_on} ${color} 0x4E80=0@1 0x4E88=1 draw
expect reject "resolve, small object" "buffer too small for AA resolve buffer" \
    "${work}/aa.bin"
expect accept "resolve, object for the largest pitch" "" "${work}/aa.bin" \
    --set-bo-size "1=${max2}"

echo "resolve bounds:"
# shellcheck disable=SC2086
assemble "${work}/full.bin" ${base} ${color_on} ${color} ${resolve} draw
expect accept "source and target exact" "" "${work}/full.bin"
expect reject "target one byte short" "buffer too small for AA resolve buffer" \
    "${work}/full.bin" --set-bo-size 1=127
# shellcheck disable=SC2086
assemble "${work}/nosrc.bin" ${base} ${color_off} ${resolve} draw
expect reject "color writes off, source unbound" "no buffer for color buffer 0" \
    "${work}/nosrc.bin"
# shellcheck disable=SC2086
assemble "${work}/offsrc.bin" ${base} ${color_off} ${color} ${resolve} draw
expect accept "color writes off, source exact" "" "${work}/offsrc.bin"
expect reject "color writes off, source one byte short" \
    "buffer too small for color buffer 0" "${work}/offsrc.bin" \
    --set-bo-size 0=127
# shellcheck disable=SC2086
assemble "${work}/four.bin" "${rows2}" 0x4F00=0 0x20B4=1 ${color_off} ${color} \
    ${resolve} draw
expect accept "color writes off, other color buffers unbound" "" "${work}/four.bin"
# shellcheck disable=SC2086
assemble "${work}/late.bin" ${base} ${color_off} draw ${resolve} draw
expect reject "resolve turned on after a depth-only draw" \
    "no buffer for color buffer 0" "${work}/late.bin"
# shellcheck disable=SC2086
assemble "${work}/rows.bin" ${base} ${color_on} ${color} ${resolve} draw \
    "${rows4}" draw
expect reject "scissor grows after a checked resolve" \
    "buffer too small for AA resolve buffer" "${work}/rows.bin" \
    --set-bo-size 0=256
# shellcheck disable=SC2086
assemble "${work}/wide.bin" ${base} ${color_on} ${color} ${resolve} draw \
    ${wide_color} draw
expect reject "pixel size grows after a checked resolve" \
    "buffer too small for AA resolve buffer" "${work}/wide.bin" \
    --set-bo-size 0=512

if [ "${failures}" -ne 0 ]; then
    echo "run_r300_cs_resolve_controls: ${failures} controls did not hold" >&2
    exit 1
fi
echo "run_r300_cs_resolve_controls: every control held"
