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

# vga_switcheroo asks the client to take over the outputs before a switch, and
# the DRM client library supplies the takeover.
radeon_switcheroo_pre_switch_declaration := void (*pre_switch)(struct pci_dev *
radeon_client_acquire_outputs_declaration := void drm_client_dev_acquire_outputs(struct drm_device *dev)
radeon_switcheroo_pre_switch_declared := $(call radeon_header_declares,linux/vga_switcheroo.h,$(radeon_switcheroo_pre_switch_declaration))
radeon_client_acquire_outputs_declared := $(call radeon_header_declares,drm/drm_client_event.h,$(radeon_client_acquire_outputs_declaration))
ifeq ($(radeon_switcheroo_pre_switch_declared)$(radeon_client_acquire_outputs_declared),10)
$(error vga_switcheroo declares pre_switch without the DRM client output takeover: $(srctree)/include/drm/drm_client_event.h)
endif
radeon_switcheroo_pre_switch_present := $(radeon_switcheroo_pre_switch_declared)

ccflags-y += -DRADEON_SWITCHEROO_PRE_SWITCH_PRESENT=$(radeon_switcheroo_pre_switch_present)

# The PCI core caches the secondary bus number that firmware gave a bridge. The
# bare field name keeps an annotated declaration visible, and a match outside
# the structure stops the compiler at the missing member.
radeon_pci_fw_sec_busnr_present := $(call radeon_header_declares,linux/pci.h,fw_sec_busnr)

ccflags-y += -DRADEON_PCI_FW_SEC_BUSNR_PRESENT=$(radeon_pci_fw_sec_busnr_present)

# The DRM client core frees the client memory through its own callback, so a
# driver that frees it after drm_client_release would free it twice.
radeon_drm_client_free_declaration := void (*free)(struct drm_client_dev *client)
radeon_drm_client_free_present := $(call radeon_header_declares,drm/drm_client.h,$(radeon_drm_client_free_declaration))

ccflags-y += -DRADEON_DRM_CLIENT_FREE_PRESENT=$(radeon_drm_client_free_present)

ifdef RADEON_HEADER_COMPAT_QUERY
.PHONY: radeon-header-compat-query
radeon-header-compat-query:
	@printf '%s\n' 'ccflags-y:' $(ccflags-y)
endif
