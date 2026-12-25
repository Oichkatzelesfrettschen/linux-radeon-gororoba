#!/bin/sh
# Compiles the fence wait functions of radeon_fence.c into a host model and
# replays two tasks that wait on one fence.
#
# usage: run_radeon_fence_shared_wait_controls.sh [RADEON_FENCE_C]
#
# With --selftest it also restores the removal of the shared queue entry on
# every exit and requires the model to refuse that source.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
model="$root/scripts/radeon_fence_shared_wait_model.c"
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
	BEGIN {
		split("radeon_fence_set_error_locked radeon_fence_signal_error_locked " \
		      "radeon_fence_release_irq_ref_locked " \
		      "radeon_fence_remove_irq_wait_locked " \
		      "radeon_fence_signal_terminal_locked radeon_fence_check_signaled " \
		      "radeon_fence_enable_signaling radeon_test_signaled " \
		      "radeon_fence_signal_terminal radeon_fence_wait_cb " \
		      "radeon_fence_default_wait", names, " ")
		for (i in names) wanted[names[i]] = 1
	}
	!body && /^struct radeon_wait_cb \{/ { body = 1; found["struct"] = 1 }
	!body && /^static / || !body && /^[a-z_]+\(/ {
		line = $0
		sub(/\(.*/, "", line)
		n = split(line, part, /[ *]+/)
		if (part[n] in wanted && !(part[n] in found)) {
			body = 1
			found[part[n]] = 1
			if ($0 !~ /^static /) print prev
		}
	}
	body { print }
	body && /^\};?$/ { body = 0; print "" }
	{ prev = $0 }
	END {
		for (name in wanted) if (!(name in found)) {
			print "missing function: " name > "/dev/stderr"
			bad = 1
		}
		if (!("struct" in found)) bad = 1
		exit bad
	}' "$1"
}

run_model() {
	dir=$work/$1
	mkdir -p "$dir"
	extract "$2" > "$dir/fence_wait_source.inc"
	"$CC" -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-unused-function \
		-I "$dir" -o "$dir/model" "$model"
	"$dir/model"
}

run_model source "$source_file"

if [ "$selftest" -eq 1 ]; then
	awk '
	/release_ref = radeon_test_signaled\(fence\) &&/ {
		getline
		print "\trelease_ref = radeon_fence_remove_irq_wait_locked(fence);"
		changed++
		next
	}
	{ print }
	END { exit changed != 1 }' "$source_file" > "$work/early_removal.c"
	if run_model mutant "$work/early_removal.c" > "$work/mutant.log"; then
		echo 'FAIL: the model accepts the removal on every exit' >&2
		exit 1
	fi
	[ "$(grep -c '^FAIL' "$work/mutant.log")" -eq 5 ] || {
		cat "$work/mutant.log" >&2
		echo 'FAIL: the mutant fails another number of cases than 5' >&2
		exit 1
	}
	[ "$(grep -c '^PASS: control' "$work/mutant.log")" -eq 3 ] || {
		cat "$work/mutant.log" >&2
		echo 'FAIL: a control case depends on the mutated line' >&2
		exit 1
	}
	echo 'selftest: the removal on every exit fails its five cases and no control'
fi
