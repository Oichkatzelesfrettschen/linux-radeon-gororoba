#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Calibration for the sample count in the color and depth footprint gates of
# replay_r300_cs_track, over streams assembled here from raw packet words and
# explicit buffer-object sizes.
#
# With AA_ENABLE set in GB_AA_CONFIG, the color and depth buffers hold every
# sample, so r100_cs_track_check bounds pitch * cpp * maxy * samples + offset
# against each object.
#
# Usage: run_r300_cs_multisample_controls.sh <replay-tool> <workdir>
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
bo 1 role=depth size=262144 read_domains=0x0 write_domain=0x2
BUNDLE

# assemble <out> <zb_cntl> <aa_config>...: one immediate draw with every
# GB_AA_CONFIG value written in order before the buffers.  "after" in place of
# the first value moves the writes behind a first draw.
assemble() {
    "${PYTHON:-python3}" - "$@" <<'PY'
import struct, sys
out, zb_cntl, values = sys.argv[1], int(sys.argv[2], 0), sys.argv[3:]
after = bool(values) and values[0] == "after"
values = [int(v, 0) for v in values[after:]]
words = []
def pkt0(reg, value):
    words.extend([reg >> 2, value & 0xffffffff])
def reloc(idx):
    words.extend([(3 << 30) | (0x10 << 8), idx * 4])
def draw():
    words.extend([(3 << 30) | (1 << 16) | (0x35 << 8), 0x00010030, 0])
if not after:
    for value in values:
        pkt0(0x4020, value)
pkt0(0x4F00, zb_cntl)
pkt0(0x4F10, 0)
pkt0(0x4F24, 32)
pkt0(0x4F20, 0)
reloc(1)
pkt0(0x4E00, 0)
pkt0(0x4E0C, 0xF)
pkt0(0x20B4, 1)
pkt0(0x4E38, 0x00C00000 | 16)
pkt0(0x4E28, 0)
reloc(0)
draw()
if after:
    for value in values:
        pkt0(0x4020, value)
    draw()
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

echo "color footprint by sample count:"
assemble "${work}/unset.bin" 0
expect accept "no GB_AA_CONFIG write, one-sample object" "" "${work}/unset.bin"
assemble "${work}/off.bin" 0 0x6
expect accept "AA_ENABLE clear with a sample field, one-sample object" "" \
    "${work}/off.bin"
for case in "2 0x1" "3 0x3" "4 0x5" "6 0x7"; do
    samples=${case% *}
    need=$((262144 * samples))
    assemble "${work}/aa${samples}.bin" 0 "${case#* }"
    expect accept "${samples} samples, exact object" "" "${work}/aa${samples}.bin" \
        --set-bo-size "0=${need}"
    expect reject "${samples} samples, one byte short" \
        "buffer too small for color buffer 0 (need ${need}" \
        "${work}/aa${samples}.bin" --set-bo-size "0=$((need - 1))"
done
expect reject "4 samples, one-sample object" "buffer too small for color buffer 0" \
    "${work}/aa4.bin"
assemble "${work}/late.bin" 0 after 0x5
expect reject "4 samples selected after the first draw" \
    "buffer too small for color buffer 0" "${work}/late.bin"
assemble "${work}/back.bin" 0 0x5 0
expect accept "4 samples selected, then cleared before the draw" "" \
    "${work}/back.bin"

echo "depth footprint by sample count:"
assemble "${work}/z4.bin" 2 0x5
expect accept "4 samples, exact depth object" "" "${work}/z4.bin" \
    --set-bo-size 0=1048576 --set-bo-size 1=1048576
expect reject "4 samples, one-sample depth object" "buffer too small for z buffer" \
    "${work}/z4.bin" --set-bo-size 0=1048576

if [ "${failures}" -ne 0 ]; then
    echo "run_r300_cs_multisample_controls: ${failures} controls did not hold" >&2
    exit 1
fi
echo "run_r300_cs_multisample_controls: every control held"
