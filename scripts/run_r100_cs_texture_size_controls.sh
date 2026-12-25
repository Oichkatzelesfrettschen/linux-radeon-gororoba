#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Controls for the texture size check of the command checker.  The functions
# under test are cut out of drivers/gpu/drm/radeon/r100.c and compiled as they
# stand, so a change of the kernel source changes the result.
#
# Usage: run_r100_cs_texture_size_controls.sh <workdir> [r100.c]
#
# Exit 0 when every control holds, 1 when one does not, 2 when the source no
# longer holds the functions.

set -eu

work="$1"
root=$(git rev-parse --show-toplevel)
source="${2:-${root}/drivers/gpu/drm/radeon/r100.c}"
mkdir -p "${work}"

cut="${work}/checks.inc"
: > "${cut}"
for name in "static u64 r100_track_compress_size(" "static int r100_cs_track_cube(" \
        "static int r100_cs_track_texture_check("; do
    awk -v name="${name}" '
        index($0, name) == 1 { hold = $0; on = 1; next }
        on == 1 && /;$/ && hold != "" && !/^{/ { on = 0; hold = ""; next }
        on == 1 && hold != "" { hold = hold "\n" $0; if (/^{/) { print hold; hold = ""; on = 2 } next }
        on == 2 { print; if (/^}/) { on = 0; done = 1 } }
        END { exit !done }' "${source}" >> "${cut}" || {
        echo "run_r100_cs_texture_size_controls: ${name} not found" >&2
        exit 2
    }
done

cat > "${work}/controls.c" <<'CC'
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t u64;
#define EINVAL 22
#define dev_warn_once(dev, ...) ((void)(dev))
enum { CHIP_RS200 = 1, CHIP_R300, CHIP_RV515 };
#define R100_TRACK_COMP_NONE 0
#define R100_TRACK_COMP_DXT1 1
#define R100_TRACK_COMP_DXT35 2

struct radeon_bo { unsigned long size; };
struct radeon_device { void *dev; int family; };
struct r100_cs_cube_info {
	struct radeon_bo *robj;
	unsigned offset, width, height;
};
struct r100_cs_track_texture {
	struct radeon_bo *robj;
	struct r100_cs_cube_info cube_info[5];
	unsigned pitch, width, height, num_levels, cpp, tex_coord_type;
	unsigned txdepth, width_11, height_11;
	bool use_pitch, enabled, lookup_disable, roundup_w, roundup_h;
	unsigned compress_format;
};
struct r100_cs_track {
	unsigned num_texture;
	bool separate_cube;
	struct r100_cs_track_texture textures[16];
};
static unsigned long radeon_bo_size(struct radeon_bo *bo) { return bo->size; }
static unsigned long roundup_pow_of_two(unsigned long v)
{
	unsigned long p = 1;

	while (p < v)
		p <<= 1;
	return p;
}
static void r100_cs_track_texture_print(struct r100_cs_track_texture *t) { (void)t; }
#include "checks.inc"

static int failures;

static void expect(const char *label, int family, unsigned width, unsigned height,
		   unsigned log2_depth, unsigned cpp, unsigned format,
		   unsigned long object, bool accept)
{
	static struct r100_cs_track track;
	struct radeon_device rdev = { NULL, family };
	struct radeon_bo bo = { object };
	struct r100_cs_track_texture *t = &track.textures[0];
	bool got;

	memset(&track, 0, sizeof(track));
	track.num_texture = 16;
	t->enabled = true;
	t->robj = &bo;
	t->width = width;
	t->height = height;
	t->txdepth = log2_depth;
	t->tex_coord_type = log2_depth ? 1 : 0;
	t->cpp = cpp;
	t->compress_format = format;
	got = r100_cs_track_texture_check(&rdev, &track) == 0;
	printf("  %-52s %s%s\n", label, got ? "accept" : "reject",
	       got == accept ? "" : ", the other verdict expected");
	failures += got != accept;
}

int main(void)
{
	expect("2D 2048 x 2048, exact object", CHIP_R300, 2048, 2048, 0, 4, 0,
	       2048UL * 2048 * 4, true);
	expect("2D 2048 x 2048, one byte short", CHIP_R300, 2048, 2048, 0, 4, 0,
	       2048UL * 2048 * 4 - 1, false);
	expect("3D 256 x 256 x 256, exact object", CHIP_R300, 256, 256, 8, 4, 0,
	       256UL * 256 * 256 * 4, true);
	expect("3D 2048 x 2048 x 1024, 4 KiB object", CHIP_R300, 2048, 2048, 10,
	       4, 0, 4096, false);
	expect("3D 2048 x 2048 x 1024 DXT5, 4 KiB object", CHIP_R300, 2048, 2048,
	       10, 1, R100_TRACK_COMP_DXT35, 4096, false);
	expect("3D 4096 x 4096 x 1024 DXT5, 4 KiB object", CHIP_RV515, 4096, 4096,
	       10, 1, R100_TRACK_COMP_DXT35, 4096, false);
	return failures ? 1 : 0;
}
CC
cc -O2 -Wall -Wextra -Werror -Wno-sign-compare -I "${work}" -o "${work}/controls" "${work}/controls.c"
if ! "${work}/controls"; then
    echo "run_r100_cs_texture_size_controls: a control did not hold" >&2
    exit 1
fi
echo "run_r100_cs_texture_size_controls: every control held"
