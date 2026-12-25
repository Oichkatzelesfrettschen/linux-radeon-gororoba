#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Controls for a draw that a plain register write starts, over streams
# assembled here from raw packet words.
#
# A write of VAP_VF_CNTL with a primitive type starts a draw, and a vertex list
# needs no further data.  Only the draw packets run the buffer checks, so the
# parser refuses the primitive type in a register write.
#
# Usage: run_r300_cs_draw_trigger_controls.sh <replay-tool> <workdir>
#
# Exit 0 when every control holds, 1 when one does not.

set -eu

tool="$1"
work="$2"
failures=0
mkdir -p "${work}"
printf 'family rs480\nbo 0 role=color size=64 read_domains=0x0 write_domain=0x2\n' \
    > "${work}/bundle.txt"

expect() {
    want="$1"
    label="$2"
    value="$3"
    "${PYTHON:-python3}" -c 'import struct, sys
open(sys.argv[1], "wb").write(struct.pack("<2I", 0x2084 >> 2, int(sys.argv[2], 0)))' \
        "${work}/ib.bin" "${value}"
    out=$("${tool}" "${work}/bundle.txt" "${work}/ib.bin" 2>&1) && rc=0 || rc=$?
    got=reject
    [ "${rc}" -ne 0 ] || got=accept
    if [ "${got}" = reject ]; then
        printf '%s\n' "${out}" | grep -qF "draw outside of a draw packet" ||
            got="other error (${rc})"
    fi
    printf '  %-44s %s\n' "${label}" "${got}"
    [ "${got}" = "${want}" ] || {
        echo "    ${want} expected" >&2
        failures=$((failures + 1))
    }
}

expect accept "no primitive type" 0x00000000
expect accept "vertex list, count 3, no primitive type" 0x00030020
expect reject "vertex list, count 3, triangle list" 0x00030024
expect reject "embedded data, count 1, point list" 0x00010031
expect reject "highest primitive type" 0x0000000F

if [ "${failures}" -ne 0 ]; then
    echo "run_r300_cs_draw_trigger_controls: ${failures} controls did not hold" >&2
    exit 1
fi
echo "run_r300_cs_draw_trigger_controls: every control held"
