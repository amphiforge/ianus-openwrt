include $(TOPDIR)/rules.mk

PKG_NAME:=ianus-vnext-fw4
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE.ianus
PKGARCH:=all

include $(INCLUDE_DIR)/package.mk

define Package/ianus-vnext-fw4
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Ianus vNext scoped firewall4 AWG admission
  DEPENDS:=+firewall4 +nftables-json
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(INSTALL_DATA) ./LICENSE.ianus "$(PKG_BUILD_DIR)/LICENSE.ianus"
endef

define Build/Compile
endef

define Package/ianus-vnext-fw4/install
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/table-pre \
		$(1)/usr/share/nftables.d/chain-pre/forward_lan $(1)/usr/share/nftables.d/chain-pre/srcnat \
		$(1)/usr/share/ianus-vnext/licenses
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/LICENSE.ianus" $(1)/usr/share/ianus-vnext/licenses/Ianus-FW4.txt
	$(INSTALL_DATA) ./files/usr/share/nftables.d/table-pre/90-ianus-vnext-awg.nft \
		$(1)/usr/share/nftables.d/table-pre/
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/forward_lan/90-ianus-vnext-awg.nft \
		$(1)/usr/share/nftables.d/chain-pre/forward_lan/
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/srcnat/90-ianus-vnext-awg.nft \
		$(1)/usr/share/nftables.d/chain-pre/srcnat/
endef

$(eval $(call BuildPackage,ianus-vnext-fw4))
