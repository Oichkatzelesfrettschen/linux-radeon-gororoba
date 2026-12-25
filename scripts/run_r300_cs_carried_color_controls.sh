#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Calibration for the color state a stream inherits, over streams assembled
# here from raw packet words.
#
# RB3D_COLOR_CHANNEL_MASK, RB3D_BLENDCNTL and ZB_BW_CNTL keep their values
# between submissions.  The color bound is skipped only when the stream itself
# turns all three color accesses off.
#
# Usage: run_r300_cs_carried_color_controls.sh <replay-tool> <workdir>
#
# Exit 0 when every control holds, 1 when one does not.

set -eu

tool="$1"
work="$2"
failures=0
mkdir -p "${work}"

# One sample at pitch 16 * cpp 4 * maxy 4096 takes 262144 bytes.
bundle="${work}/bundle.txt"
cat > "${bundle}" <<'BUNDLE'
family rs480
bo 0 role=color size=262144 read_domains=0x0 write_domain=0x2
BUNDLE

# assemble <out> <target> <reg=value>...: one immediate draw with depth off.
# target "bound" binds color buffer 0, "none" binds no buffer.
assemble() {
    "${PYTHON:-python3}" - "$@" <<'PY'
import struct, sys
out, target, writes = sys.argv[1], sys.argv[2], sys.argv[3:]
words = []
def pkt0(reg, value):
    words.extend([reg >> 2, value & 0xffffffff])
pkt0(0x4F00, 0)
for write in writes:
    reg, value = write.split("=")
    pkt0(int(reg, 0), int(value, 0))
pkt0(0x4E00, 0)
pkt0(0x20B4, 1)
if target == "bound":
    pkt0(0x4E38, 0x00C00000 | 16)
    pkt0(0x4E28, 0)
    words.extend([(3 << 30) | (0x10 << 8), 0])
words.extend([(3 << 30) | (1 << 16) | (0x35 << 8), 0x00010030, 0])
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

mask=0x4E0C blend=0x4E04 clear=0x4F1C

echo "no color buffer bound:"
assemble "${work}/off.bin" none "${mask}=0" "${blend}=0" "${clear}=0"
expect accept "mask, blend read and clear written off" "" "${work}/off.bin"
assemble "${work}/nomask.bin" none "${blend}=0" "${clear}=0"
expect reject "mask left unwritten" "no buffer for color buffer 0" \
    "${work}/nomask.bin"
assemble "${work}/noblend.bin" none "${mask}=0" "${clear}=0"
expect reject "blend control left unwritten" "no buffer for color buffer 0" \
    "${work}/noblend.bin"
assemble "${work}/noclear.bin" none "${mask}=0" "${blend}=0"
expect reject "bandwidth control left unwritten" "no buffer for color buffer 0" \
    "${work}/noclear.bin"

echo "color buffer bound, mask left unwritten:"
assemble "${work}/bound.bin" bound "${blend}=0" "${clear}=0"
expect accept "exact object" "" "${work}/bound.bin"
expect reject "one byte short" "buffer too small for color buffer 0" \
    "${work}/bound.bin" --set-bo-size 0=262143

if [ "${failures}" -ne 0 ]; then
    echo "run_r300_cs_carried_color_controls: ${failures} controls did not hold" >&2
    exit 1
fi
echo "run_r300_cs_carried_color_controls: every control held"
