#!/usr/bin/env python3
"""Run radeon_align_pitch from the driver source against its pitch contract.

A u32 dumb-buffer width converts to int at the call, and callers store the
result in unsigned fields.  The function therefore returns either zero, which
callers refuse, or the exact aligned pitch as a positive int.  The check
compiles the function body with the host compiler, so it proves the
arithmetic and leaves the kernel build to its own gate.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path("drivers/gpu/drm/radeon/radeon_gem.c")
HARNESS = """
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
struct radeon_device { int avivo; };
#define ASIC_IS_AVIVO(rdev) ((rdev)->avivo)
#define check_add_overflow(a, b, d) __builtin_add_overflow(a, b, d)
#define check_mul_overflow(a, b, d) __builtin_mul_overflow(a, b, d)
%s
int main(void)
{
	static const uint32_t width[] = {
		0, 1, 15, 16, 17, 63, 64, 65, 1280, 1366, 4096, 8191, 16384,
		INT_MAX / 4 - 64, INT_MAX / 4, INT_MAX - 256, INT_MAX - 1, INT_MAX,
		0x80000000u, 0x80000001u, 0xffffff00u, 0xffffffffu,
	};
	for (int large = 0; large < 2; large++)
	for (int cpp = 1; cpp <= 4; cpp++)
	for (unsigned i = 0; i < sizeof(width) / sizeof(width[0]); i++) {
		struct radeon_device rdev = { .avivo = large };
		int64_t mask = cpp == 1 ? (large ? 255 : 127) :
			       cpp == 2 ? (large ? 127 : 31) : (large ? 63 : 15);
		int64_t wide = (((int64_t)width[i] + mask) & ~mask) * cpp;
		bool fits = (int64_t)width[i] + mask <= INT_MAX && wide <= INT_MAX;
		uint32_t pitch = radeon_align_pitch(&rdev, width[i], cpp, false);
		if (pitch != (fits ? (uint32_t)wide : 0)) {
			printf("width %%u cpp %%d large %%d: pitch %%u\\n",
			       width[i], cpp, large, pitch);
			return 1;
		}
	}
	return 0;
}
"""
MUTATIONS = (
    ("negative width refusal removed", "if (width < 0)\n\t\treturn 0;", ""),
    (
        "alignment overflow accepted",
        "if (check_add_overflow(aligned, pitch_mask, &aligned))\n\t\treturn 0;",
        "aligned = (int)((unsigned int)aligned + pitch_mask);",
    ),
    (
        "pitch overflow accepted",
        "if (check_mul_overflow(aligned, cpp, &pitch))\n\t\treturn 0;",
        "pitch = (int)((unsigned int)aligned * cpp);",
    ),
)


def function_text(source: str) -> str:
    match = re.search(r"^int radeon_align_pitch\(.*?^}\n", source, re.M | re.S)
    if match is None:
        raise ValueError(f"{SOURCE}: radeon_align_pitch is absent")
    return match.group(0)


def verdict(function: str) -> str:
    """Return an empty string when the function meets the contract."""
    with tempfile.TemporaryDirectory() as scratch:
        unit = Path(scratch) / "pitch.c"
        unit.write_text(HARNESS % function, encoding="utf-8")
        binary = Path(scratch) / "pitch"
        subprocess.run(
            [os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Werror"]
            + ["-o", str(binary), str(unit)],
            check=True,
        )
        run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
        return "" if run.returncode == 0 else run.stdout.strip() or "crash"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).parents[1])
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    function = function_text((args.root / SOURCE).read_text(encoding="utf-8"))
    failure = verdict(function)
    if failure:
        print(f"FAIL radeon_align_pitch: {failure}")
        return 1
    if args.selftest:
        for name, old, new in MUTATIONS:
            if function.count(old) != 1:
                print(f"FAIL selftest: {name}: anchor is absent")
                return 1
            if not verdict(function.replace(old, new)):
                print(f"FAIL selftest: {name} passes")
                return 1
            print(f"selftest known-bad rejected: {name}")
    print("radeon_align_pitch: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
