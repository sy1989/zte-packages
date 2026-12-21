# SPDX-License-Identifier: LGPL-2.1-or-later
#
# libmicroxml - small XML library required by easycwmp
# Source: https://github.com/pivasoftware/microxml
# The official easycwmp.org/download/libmicroxml.tar.gz feed package is gone;
# this pinpoints the same commit (2015-03-18) the old package used.

include $(TOPDIR)/rules.mk

PKG_NAME:=libmicroxml
# 源码 commit 日期 2015-03-18（caa8d3e6）；apk 版本号不能带连字符，写成 20150318
PKG_VERSION:=20150318
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/pivasoftware/microxml.git
PKG_SOURCE_VERSION:=caa8d3e6887f5c70e54df555dd78e4e45cfa74cc
PKG_SOURCE_SUBDIR:=$(PKG_NAME)-$(PKG_VERSION)
PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_MIRROR_HASH:=skip

PKG_LICENSE:=LGPL-2.1-or-later
PKG_LICENSE_FILES:=COPYING
PKG_FIXUP:=autoreconf
PKG_INSTALL:=1

include $(INCLUDE_DIR)/package.mk

define Package/libmicroxml
  SECTION:=libs
  CATEGORY:=Libraries
  TITLE:=Small XML parsing library (microxml)
  URL:=https://github.com/pivasoftware/microxml
endef

define Package/libmicroxml/description
  A small XML parsing library (a fork of Mini-XML) used by easycwmp to parse
  and build SOAP/XML messages. Provides libmicroxml.so.1 and mxml.h.
endef

define Build/Configure
	$(call Build/Configure/Default, \
		--enable-shared \
		--enable-static)
endef

define Build/InstallDev
	$(INSTALL_DIR) $(1)/usr/include
	$(CP) $(PKG_INSTALL_DIR)/usr/include/microxml.h $(1)/usr/include/
	$(INSTALL_DIR) $(1)/usr/lib
	$(CP) $(PKG_INSTALL_DIR)/usr/lib/libmicroxml.so* $(1)/usr/lib/
	$(CP) $(PKG_INSTALL_DIR)/usr/lib/libmicroxml.a $(1)/usr/lib/
	$(INSTALL_DIR) $(1)/usr/lib/pkgconfig
	$(CP) $(PKG_INSTALL_DIR)/usr/lib/pkgconfig/microxml.pc $(1)/usr/lib/pkgconfig/
endef

define Package/libmicroxml/install
	$(INSTALL_DIR) $(1)/usr/lib
	$(CP) $(PKG_INSTALL_DIR)/usr/lib/libmicroxml.so.* $(1)/usr/lib/
endef

$(eval $(call BuildPackage,libmicroxml))
