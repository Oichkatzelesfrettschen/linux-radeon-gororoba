# SPDX-License-Identifier: MIT

# Resolve kernel interfaces from the target headers. A stable branch carries
# interface changes without a major version step, so the declaration text
# selects each call form.
#
# $(call radeon_header_declares,HEADER,TEXT) gives 1 when include/HEADER of
# the target kernel contains TEXT and 0 when it does not. An absent header
# stops Kbuild.
radeon_header_declares = $(if $(wildcard $(srctree)/include/$(1)),$(if $(findstring $(2),$(file <$(srctree)/include/$(1))),1,0),$(error missing target kernel header: $(srctree)/include/$(1)))

# vga_client_register passes a private data pointer to the decode callback.
radeon_vga_decode_data_declaration := unsigned int (*set_decode)(void *data, bool state)
radeon_vga_decode_data_arg_present := $(call radeon_header_declares,linux/vgaarb.h,$(radeon_vga_decode_data_declaration))

ccflags-y += -DRADEON_VGA_DECODE_DATA_ARG_PRESENT=$(radeon_vga_decode_data_arg_present)

ifdef RADEON_HEADER_COMPAT_QUERY
.PHONY: radeon-header-compat-query
radeon-header-compat-query:
	@printf '%s\n' 'ccflags-y:' $(ccflags-y)
endif
