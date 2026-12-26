#!/bin/sh
# Compiles the lockup check of radeon_fence.c into a host model and replays it
# with refused hardware access.
#
# usage: run_radeon_fence_lockup_check_controls.sh [--selftest] [RADEON_FENCE_C]
#
# With --selftest it also restores the check that ends while the ring owes a
# fence and requires the model to refuse that source.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
model="$root/scripts/radeon_fence_lockup_check_model.c"
selftest=0
if [ "${1:-}" = --selftest ]; then
	selftest=1
	shift
fi
source_file=$root/drivers/gpu/drm/radeon/radeon_fence.c
[ "$#" -eq 0 ] || source_file=$1
CC=${CC:-cc}

work=$(mktemp -d)
trap 'find "$work" -type f -delete; find "$work" -depth -type d -delete' EXIT

extract() {
	awk '
	!body && /^static (bool|void) radeon_fence_check_(wanted|lockup)\(/ {
		body = 1
		found++
	}
	body { print }
	body && /^}$/ { body = 0; print "" }
	END { exit found != 2 }' "$1"
}

run_model() {
	dir=$work/$1
	mkdir -p "$dir"
	extract "$2" > "$dir/fence_lockup_source.inc"
	"$CC" -std=gnu11 -Wall -Wextra -Werror -I "$dir" -o "$dir/model" "$model"
	"$dir/model"
}

run_model source "$source_file"

if [ "$selftest" -eq 1 ]; then
	awk '
	/return READ_ONCE\(driver->delayed_irq\) \|\|$/ {
		getline
		print "\treturn READ_ONCE(driver->delayed_irq);"
		changed++
		next
	}
	{ print }
	END { exit changed != 1 }' "$source_file" > "$work/irq_only.c"
	if run_model mutant "$work/irq_only.c" > "$work/mutant.log"; then
		echo 'FAIL: the model accepts a check that forgets the fence' >&2
		exit 1
	fi
	if [ "$(grep -c '^FAIL' "$work/mutant.log")" -ne 4 ] ||
	   [ "$(grep -c '^PASS: control' "$work/mutant.log")" -ne 7 ]; then
		cat "$work/mutant.log" >&2
		echo 'FAIL: the mutant fails other cases than the four with a fence' >&2
		exit 1
	fi
	echo 'selftest: the check that forgets the fence fails its four cases and no control'
fi
