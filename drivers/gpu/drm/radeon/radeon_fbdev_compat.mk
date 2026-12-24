# SPDX-License-Identifier: MIT

# The fbdev helper declarations live in include/drm/clients on a kernel that
# builds them into the DRM client library, and in include/drm otherwise.
radeon_fbdev_client_header := $(srctree)/include/drm/clients/drm_fbdev_helper.h
radeon_drm_fbdev_client_header_present := $(if $(wildcard $(radeon_fbdev_client_header)),1,0)

ifeq ($(radeon_drm_fbdev_client_header_present),1)
radeon_fb_helper_api_header := $(radeon_fbdev_client_header)
else
radeon_fb_helper_api_header := $(srctree)/include/drm/drm_fb_helper.h
endif
radeon_fb_helper_alloc_info_declaration := drm_fb_helper_alloc_info(struct drm_fb_helper *fb_helper)

ifeq ($(wildcard $(radeon_fb_helper_api_header)),)
$(error missing DRM fb helper API header: $(radeon_fb_helper_api_header))
endif

radeon_drm_fb_helper_alloc_info_present := $(if $(findstring $(radeon_fb_helper_alloc_info_declaration),$(file <$(radeon_fb_helper_api_header))),1,0)

ccflags-y += -DRADEON_DRM_FBDEV_CLIENT_HEADER_PRESENT=$(radeon_drm_fbdev_client_header_present)
ccflags-y += -DRADEON_DRM_FB_HELPER_ALLOC_INFO_PRESENT=$(radeon_drm_fb_helper_alloc_info_present)

ifdef RADEON_FBDEV_COMPAT_QUERY
.PHONY: radeon-fbdev-compat-query
radeon-fbdev-compat-query:
	@printf '%s\n' \
		'RADEON_DRM_FBDEV_CLIENT_HEADER_PRESENT=$(radeon_drm_fbdev_client_header_present)' \
		'RADEON_DRM_FB_HELPER_ALLOC_INFO_PRESENT=$(radeon_drm_fb_helper_alloc_info_present)' \
		'ccflags-y=$(ccflags-y)'
endif
