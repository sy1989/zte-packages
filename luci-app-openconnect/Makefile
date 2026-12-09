# SPDX-License-Identifier: MIT
#
# luci-app-openconnect - ZXSEC-accelerated OpenConnect VPN status & control

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-openconnect
PKG_VERSION:=1.0.0
PKG_RELEASE:=2
PKG_LICENSE:=MIT

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-openconnect
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI OpenConnect VPN status, control and ZXSEC telemetry
  DEPENDS:=+luci-base +luci-mod-network +luci-proto-openconnect +rpcd +openconnect
  DEFAULT:=n
endef
define Package/luci-app-openconnect/description
  Status page and control panel for the netifd 'openconnect' interface:
  connection state, ZXSEC hardware record-layer telemetry (per-direction
  packets/bytes, HW batch statistics from /var/run/openconnect-zxsec.stats),
  logs, basic connection settings written to /etc/config/network, and a
  per-interface multi-server switcher that keeps network uri/auto in sync.

  The netifd protocol UI itself comes from luci-proto-openconnect: this
  package only provides the 'luci.openconnect' rpcd backend (status, logs,
  actions, certificate read/write) plus the overview page. It used to ship
  its own www/luci-static/resources/protocol/openconnect.js, which collided
  with luci-proto-openconnect on apk (both packages owning the same path).
endef

define Package/luci-app-openconnect/conffiles
/etc/config/openconnect-ui
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/ 2>/dev/null || true
	$(CP) ./htdocs ./root $(PKG_BUILD_DIR)/
endef

define Build/Compile
	true
endef

define Package/luci-app-openconnect/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/openconnect-ui $(1)/etc/config/openconnect-ui

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./root/etc/uci-defaults/99-openconnect-defaults $(1)/etc/uci-defaults/99-openconnect-defaults

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/openconnect-servers $(1)/etc/init.d/openconnect-servers

	$(INSTALL_DIR) $(1)/usr/libexec/openconnect
	$(INSTALL_BIN) ./root/usr/libexec/openconnect/switch $(1)/usr/libexec/openconnect/switch

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./root/usr/libexec/rpcd/luci.openconnect $(1)/usr/libexec/rpcd/luci.openconnect

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-openconnect.json $(1)/usr/share/luci/menu.d/luci-app-openconnect.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-openconnect.json $(1)/usr/share/rpcd/acl.d/luci-app-openconnect.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/openconnect
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/openconnect/overview.js $(1)/www/luci-static/resources/view/openconnect/overview.js
endef

$(eval $(call BuildPackage,luci-app-openconnect))
