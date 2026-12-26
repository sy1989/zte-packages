# SPDX-License-Identifier: GPL-2.0-only
#
# luci-app-zte-tr069 - TR069 dedicated management channel (VLAN + isolated
# routing + per-domain DNS tunnel) for ZWRT (ZTE OpenWrt) routers.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-zte-tr069
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-zte-tr069
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for ZTE TR069 dedicated channel
  DEPENDS:=+luci-base +rpcd +easycwmp +iproute2 +ipcalc
  PKGARCH:=all
endef

define Package/luci-app-zte-tr069/description
  Configures an isolated TR069 management channel on ZWRT: a DHCP VLAN
  sub-interface with no default route, peer DNS disabled, a private routing
  table, and a per-domain DNS tunnel for the ACS hostname. Modelled on the
  ZWRT zte-iptv dedicated-channel pattern. Includes a LuCI page under
  Network -> TR069 Channel.
endef

define Package/luci-app-zte-tr069/conffiles
/etc/config/tr069
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	true
endef

define Package/luci-app-zte-tr069/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DATA) ./root/etc/config/tr069 $(1)/etc/config/tr069

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/zte-tr069 $(1)/etc/init.d/zte-tr069

	$(INSTALL_DIR) $(1)/etc/udhcpc.user.d
	$(INSTALL_BIN) ./root/etc/udhcpc.user.d/50-zte-tr069 $(1)/etc/udhcpc.user.d/50-zte-tr069

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./root/etc/hotplug.d/iface/96-zte-tr069 $(1)/etc/hotplug.d/iface/96-zte-tr069

	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./root/usr/sbin/zte-tr069-ctl $(1)/usr/sbin/zte-tr069-ctl
	$(INSTALL_BIN) ./root/usr/sbin/zte-tr069-port-sync $(1)/usr/sbin/zte-tr069-port-sync
	$(INSTALL_BIN) ./root/usr/sbin/zte-vendor-collect $(1)/usr/sbin/zte-vendor-collect

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-zte-tr069.json $(1)/usr/share/luci/menu.d/luci-app-zte-tr069.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-zte-tr069.json $(1)/usr/share/rpcd/acl.d/luci-app-zte-tr069.json

	$(INSTALL_DIR) $(1)/usr/share/zte-tr069
	$(INSTALL_DATA) ./root/usr/share/zte-tr069/presets.json $(1)/usr/share/zte-tr069/presets.json
	$(INSTALL_DATA) ./root/usr/share/zte-tr069/vendor-params.json $(1)/usr/share/zte-tr069/vendor-params.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/zte-tr069
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/zte-tr069/main.js $(1)/www/luci-static/resources/view/zte-tr069/main.js
endef

$(eval $(call BuildPackage,luci-app-zte-tr069))
