include $(TOPDIR)/rules.mk

PKG_NAME:=ianus-vnext-ru
PKG_VERSION:=1
PKG_RELEASE:=3
PKG_LICENSE:=MIT AND CC0-1.0
PKG_LICENSE_FILES:=LICENSE.ianus data/ru-ipv4.LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/ianus-vnext-ru
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Ianus vNext bundled IPv4 RU classifier
  DEPENDS:=+jansson +libmbedtls +nftables-json
endef

IANUS_RU_DATA:=$(IANUS_VNEXT_SOURCE_DIR)/vnext/datasets
IANUS_RU_LICENSE:=$(IANUS_VNEXT_SOURCE_DIR)/vendor/ru/LICENSE.data

define Build/Prepare
	test -n "$(IANUS_VNEXT_SOURCE_DIR)"
	mkdir -p "$(PKG_BUILD_DIR)/data"
	$(INSTALL_DATA) "$(IANUS_VNEXT_SOURCE_DIR)/vnext/core/LICENSE.ianus" "$(PKG_BUILD_DIR)/LICENSE.ianus"
	cp "$(IANUS_VNEXT_SOURCE_DIR)"/vnext/core/ianus_ru_vnext.[ch] \
		"$(IANUS_VNEXT_SOURCE_DIR)/vnext/adapters/openwrt/ianus_ru_dataset_vnext.c" \
		"$(IANUS_RU_DATA)/install-ru-vnext.sh" "$(PKG_BUILD_DIR)/"
	cp "$(IANUS_RU_DATA)/ru-ipv4.manifest.json" \
		"$(IANUS_RU_DATA)/ru-ipv4.txt" "$(PKG_BUILD_DIR)/data/"
	cp "$(IANUS_RU_LICENSE)" "$(PKG_BUILD_DIR)/data/ru-ipv4.LICENSE"
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) \
		-std=c17 -fno-common -Wall -Wextra -Werror -I"$(PKG_BUILD_DIR)" \
		"$(PKG_BUILD_DIR)/ianus_ru_vnext.c" "$(PKG_BUILD_DIR)/ianus_ru_dataset_vnext.c" \
		-ljansson -lmbedcrypto -o "$(PKG_BUILD_DIR)/ru-dataset"
endef

define Package/ianus-vnext-ru/install
	$(SHELL) "$(PKG_BUILD_DIR)/install-ru-vnext.sh" \
		"$(1)" "$(PKG_BUILD_DIR)/ru-dataset" "$(PKG_BUILD_DIR)/data"
	$(INSTALL_DIR) $(1)/usr/share/ianus-vnext/licenses
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/LICENSE.ianus" $(1)/usr/share/ianus-vnext/licenses/Ianus-RU.txt
endef

$(eval $(call BuildPackage,ianus-vnext-ru))
