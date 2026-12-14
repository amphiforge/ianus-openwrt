# SPDX-License-Identifier: GPL-2.0-only
#
# Ianus local OpenWrt package for AmneziaWG kernel module.

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=amneziawg
PKG_VERSION:=1.0.20260611
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git
PKG_SOURCE_VERSION:=2a6e1a02ac024f54a23e18f894a279b7f870b8fb
PKG_MIRROR_HASH:=8a3a5a7e7248fd62fc4173d3c7d2720cedd4ed71d0ce87eecc0b56e12d0ba249

PKG_LICENSE:=GPL-2.0
PKG_LICENSE_FILES:=COPYING
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define KernelPackage/amneziawg
  SECTION:=kernel
  CATEGORY:=Kernel modules
  SUBMENU:=Network Support
  TITLE:=AmneziaWG kernel module
  URL:=https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
  DEPENDS:=+kmod-crypto-lib-chacha20poly1305 +kmod-crypto-lib-curve25519 +kmod-udptunnel4 +IPV6:kmod-udptunnel6
  FILES:=$(PKG_BUILD_DIR)/src/amneziawg.ko
  AUTOLOAD:=$(call AutoLoad,30,amneziawg)
endef

define KernelPackage/amneziawg/description
AmneziaWG Linux kernel module built from pinned upstream source.
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/src" \
		WIREGUARD_VERSION="$(PKG_VERSION)" \
		modules
endef

$(eval $(call KernelPackage,amneziawg))
