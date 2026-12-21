# SPDX-License-Identifier: Apache-2.0
#
# luci-app-easycwmp - LuCI configuration page for the easycwmp TR-069 client

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-easycwmp
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-easycwmp
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI configuration page for EasyCwmp (TR-069)
  DEPENDS:=+luci-base +rpcd +easycwmp
endef

define Package/luci-app-easycwmp/description
  LuCI page (Services -> EasyCwmp) for the easycwmpd TR-069 client:
  ACS URL/credentials, periodic inform, device identity, enable switch and
  start/stop/restart controls. Requires the easycwmp package for the UCI
  config and /etc/init.d/easycwmpd.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	true
endef

define Package/luci-app-easycwmp/install
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-easycwmp.json $(1)/usr/share/luci/menu.d/luci-app-easycwmp.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-easycwmp.json $(1)/usr/share/rpcd/acl.d/luci-app-easycwmp.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/easycwmp
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/easycwmp/overview.js $(1)/www/luci-static/resources/view/easycwmp/overview.js
endef

$(eval $(call BuildPackage,luci-app-easycwmp))
