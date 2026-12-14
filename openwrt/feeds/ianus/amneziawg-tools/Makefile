# SPDX-License-Identifier: GPL-2.0-only
#
# Ianus local OpenWrt package for AmneziaWG userspace tools.

include $(TOPDIR)/rules.mk

PKG_NAME:=amneziawg-tools
PKG_VERSION:=1.0.20260618.2
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/amnezia-vpn/amneziawg-tools.git
PKG_SOURCE_VERSION:=61e741780e8465a67a7d7fb6cffe14a8a15d624a
PKG_MIRROR_HASH:=45ad388fd9da0dc40bd0c7c977f3275b6d9f582fc25276a710ac219964831526

PKG_LICENSE:=GPL-2.0
PKG_LICENSE_FILES:=COPYING
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

MAKE_PATH:=src
MAKE_VARS += PLATFORM=linux WITH_BASHCOMPLETION=no WITH_WGQUICK=no WITH_SYSTEMDUNITS=no

define Package/amneziawg-tools
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=AmneziaWG userspace control program
  URL:=https://github.com/amnezia-vpn/amneziawg-tools
  DEPENDS:=+kmod-amneziawg
endef

define Package/amneziawg-tools/description
Userspace control program for AmneziaWG. The upstream build installs the
binary as awg; awg-quick is intentionally disabled for OpenWrt.
endef

define Package/amneziawg-tools/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/src/wg $(1)/usr/bin/awg
endef

$(eval $(call BuildPackage,amneziawg-tools))
