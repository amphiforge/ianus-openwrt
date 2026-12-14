include $(TOPDIR)/rules.mk

PKG_NAME:=ianus-v1
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT AND dtoa
PKG_LICENSE_FILES:=LICENSE.ianus jansson/LICENSE
PKG_USE_NINJA:=0

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

PKG_INSTALL:=
CMAKE_SOURCE_SUBDIR:=jansson
CMAKE_BINARY_SUBDIR:=jansson-build
CMAKE_OPTIONS += -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
	-DJANSSON_BUILD_SHARED_LIBS=OFF -DJANSSON_BUILD_DOCS=OFF \
	-DJANSSON_EXAMPLES=OFF -DJANSSON_WITHOUT_TESTS=ON

IANUS_JANSSON:=$(PKG_BUILD_DIR)/jansson-build/lib/libjansson.a

define Package/ianus-vnext
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Ianus v1 split routing
  DEPENDS:=+ianus-vnext-fw4 +ianus-vnext-ru +libmbedtls \
    +procd +procd-ujail +dnsmasq +ip-full +kmod-amneziawg +amneziawg-tools \
    +curl +ca-bundle +luci-ssl
endef

IANUS_CORE_MODULES:=awg_profile awg_selection registry_metadata registry_codec registry_writer \
	command_codec command_service ipv4_policy ru wan
IANUS_CORE_SUPPORT:=ianus_core ianus_supervisor_coordinator ianus_supervisor_recovery
IANUS_ADAPTER_MODULES:=awg_health awg_network awg_ownership awg_runtime capture dns_runtime \
	fw4_lease ipv4_effect ipv4_nft_owner ipv4_runtime network_activation ntp_history registry_store \
	wan_observer executor_ipc controller_child executor_publication executor_supervisor \
	executor_entry manager_publication executor_status executor_content executor_command \
	executor_effect executor_journal executor_native_checkpoint event_journal
IANUS_CORE_SOURCES:=$(addprefix vnext/core/,$(addsuffix .c,\
	$(addprefix ianus_,$(addsuffix _vnext,$(IANUS_CORE_MODULES))) $(IANUS_CORE_SUPPORT)))
IANUS_ADAPTER_SOURCES:=$(addprefix vnext/adapters/openwrt/,$(addsuffix .c,\
	$(addprefix ianus_,$(addsuffix _vnext,$(IANUS_ADAPTER_MODULES)))))
IANUS_PROGRAMS:=vnext/adapters/openwrt/ianus_command_controller_vnext.c \
	vnext/adapters/openwrt/ianus_http_relay_vnext.c vnext/adapters/openwrt/ianus_ssh_import_vnext.c
IANUS_SUPERVISOR:=vnext/openwrt/ianus_openwrt_supervisor.c
IANUS_LUCI:=ianus_api_vnext.uc ianus-api-menu.json ianus-api-acl.json \
	ianus-api.js ianus-view.js ianus-view-menu.json

define Build/Prepare
	case "$(IANUS_V1_SOURCE_ROOT)" in /*) ;; *) exit 2;; esac
	$(INSTALL_DIR) "$(PKG_BUILD_DIR)/vnext/core" "$(PKG_BUILD_DIR)/vnext/adapters/openwrt" \
		"$(PKG_BUILD_DIR)/vnext/openwrt" "$(PKG_BUILD_DIR)/vnext/luci"
	$(INSTALL_DATA) "$(IANUS_V1_SOURCE_ROOT)/vnext/core/LICENSE.ianus" "$(PKG_BUILD_DIR)/LICENSE.ianus"
	cp $(foreach path,$(IANUS_CORE_SOURCES) $(IANUS_CORE_SOURCES:.c=.h),"$(IANUS_V1_SOURCE_ROOT)/$(path)") \
		"$(PKG_BUILD_DIR)/vnext/core/"
	cp $(foreach path,$(IANUS_ADAPTER_SOURCES) $(IANUS_ADAPTER_SOURCES:.c=.h) $(IANUS_PROGRAMS),"$(IANUS_V1_SOURCE_ROOT)/$(path)") \
		"$(PKG_BUILD_DIR)/vnext/adapters/openwrt/"
	cp "$(IANUS_V1_SOURCE_ROOT)/$(IANUS_SUPERVISOR)" "$(IANUS_V1_SOURCE_ROOT)/$(IANUS_SUPERVISOR:.c=.h)" \
		"$(PKG_BUILD_DIR)/vnext/openwrt/"
	cp $(foreach name,$(IANUS_LUCI),"$(IANUS_V1_SOURCE_ROOT)/vnext/luci/$(name)") "$(PKG_BUILD_DIR)/vnext/luci/"
	cp ./src/registry-init.c "$(PKG_BUILD_DIR)/"
	$(SHELL) ./prepare-jansson.sh \
		"$(IANUS_V1_SOURCE_ROOT)/vendor/jansson/source.tar.gz.b64" \
		"$(IANUS_V1_SOURCE_ROOT)/vendor/jansson/ianus.patch" \
		"$(PKG_BUILD_DIR)/jansson"
endef

IANUS_CFLAGS:=$(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c17 -O1 -g0 -pthread \
	-fno-common -fno-omit-frame-pointer -fno-lto -fno-use-linker-plugin \
	-Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wformat=2 \
	-I"$(PKG_BUILD_DIR)/vnext/core" -I"$(PKG_BUILD_DIR)/vnext/adapters/openwrt" \
	-I"$(PKG_BUILD_DIR)/vnext/openwrt" -I"$(PKG_BUILD_DIR)/jansson-build/include"
IANUS_LDFLAGS:=$(TARGET_LDFLAGS) -Wl,--no-undefined -Wl,-z,noexecstack
IANUS_JANSSON_LINK:=-Wl,--exclude-libs,libjansson.a "$(IANUS_JANSSON)"
IANUS_REGISTRY_SOURCES:=vnext/core/ianus_registry_metadata_vnext.c vnext/core/ianus_registry_codec_vnext.c \
	vnext/core/ianus_registry_writer_vnext.c vnext/adapters/openwrt/ianus_registry_store_vnext.c

define Build/Compile
	cmake --build "$(CMAKE_BINARY_DIR)" --target jansson
	cd "$(PKG_BUILD_DIR)" && $(TARGET_CC) $(IANUS_CFLAGS) \
		$(IANUS_CORE_SOURCES) $(IANUS_ADAPTER_SOURCES) $(IANUS_SUPERVISOR) \
		vnext/adapters/openwrt/ianus_command_controller_vnext.c \
		$(IANUS_LDFLAGS) $(IANUS_JANSSON_LINK) -lmbedcrypto -o ianus-vnext-controller
	cd "$(PKG_BUILD_DIR)" && $(TARGET_CC) $(IANUS_CFLAGS) \
		vnext/adapters/openwrt/ianus_ssh_import_vnext.c vnext/adapters/openwrt/ianus_capture_vnext.c \
		$(IANUS_LDFLAGS) -lmbedcrypto -o ianus-ssh-import
	cd "$(PKG_BUILD_DIR)" && $(TARGET_CC) $(IANUS_CFLAGS) \
		vnext/adapters/openwrt/ianus_http_relay_vnext.c $(IANUS_LDFLAGS) -o ianus-http-relay
	cd "$(PKG_BUILD_DIR)" && $(TARGET_CC) $(IANUS_CFLAGS) \
		registry-init.c $(IANUS_REGISTRY_SOURCES) $(IANUS_LDFLAGS) $(IANUS_JANSSON_LINK) -lmbedcrypto -o registry-init
endef

define Package/ianus-vnext/conffiles
/etc/config/ianus
endef

define Package/ianus-vnext/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/sbin $(1)/usr/libexec/ianus-vnext \
		$(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/usr/share/luci/menu.d \
		$(1)/usr/share/rpcd/acl.d $(1)/usr/share/ucode $(1)/www/luci-static/resources/view \
		$(1)/usr/share/ianus-vnext/licenses
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/LICENSE.ianus" $(1)/usr/share/ianus-vnext/licenses/Ianus.txt
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/jansson/LICENSE" $(1)/usr/share/ianus-vnext/licenses/Jansson.txt
	$(INSTALL_BIN) "$(PKG_BUILD_DIR)/ianus-vnext-controller" $(1)/usr/sbin/
	$(INSTALL_BIN) "$(PKG_BUILD_DIR)/ianus-ssh-import" $(1)/usr/bin/
	$(INSTALL_BIN) "$(PKG_BUILD_DIR)/ianus-http-relay" $(1)/usr/libexec/
	$(INSTALL_BIN) "$(PKG_BUILD_DIR)/registry-init" $(1)/usr/libexec/ianus-vnext/
	$(INSTALL_BIN) ./files/ianus-vnext-runtime.init $(1)/etc/init.d/ianus-vnext-runtime
	$(INSTALL_BIN) ./files/ianus-vnext.init $(1)/etc/init.d/ianus-vnext
	$(INSTALL_CONF) ./files/ianus.config $(1)/etc/config/ianus
	$(INSTALL_BIN) ./files/ianus-vnext-defaults $(1)/etc/uci-defaults/80-ianus-vnext
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/vnext/luci/ianus_api_vnext.uc" $(1)/usr/share/ucode/
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/vnext/luci/ianus-api-acl.json" $(1)/usr/share/rpcd/acl.d/luci-app-ianus-vnext.json
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/vnext/luci/ianus-api-menu.json" $(1)/usr/share/luci/menu.d/ianus-api.json
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/vnext/luci/ianus-view-menu.json" $(1)/usr/share/luci/menu.d/ianus-vnext.json
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/vnext/luci/ianus-api.js" $(1)/www/luci-static/resources/
	$(INSTALL_DATA) "$(PKG_BUILD_DIR)/vnext/luci/ianus-view.js" $(1)/www/luci-static/resources/view/ianus-vnext.js
endef

$(eval $(call BuildPackage,ianus-vnext))
