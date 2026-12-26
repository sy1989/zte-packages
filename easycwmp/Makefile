# Copyright (C) 2012-2016 PIVA Software <www.pivasoftware.com>
# 	Author: MOHAMED Kallel <mohamed.kallel@pivasoftware.com>
# 	Author: ANIS ELLOUZE <anis.ellouze@pivasoftware.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=easycwmp
PKG_VERSION:=1.8.6
PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=http://easycwmp.org/downloads/easycwmp/
PKG_MD5SUM:=d25db6ff57e12034b36fec3d43ce2566
PKG_LICENSE:=GPL-2.0
PKG_LICENSE_FILES:=COPYING

PKG_FIXUP:=autoreconf

PKG_CONFIG_DEPENDS:= \
	CONFIG_EASYCWMP_DEBUG \
	CONFIG_EASYCWMP_DEVEL

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/easycwmp
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=CWMP client (using libcurl)
  DEPENDS:=+libubus +libuci +libubox +libmicroxml +libjson-c +libcurl +curl
endef

define Package/easycwmp/description
 An open source implementation of the client CWMP (TR-069) protocol
endef

define Package/easycwmp/config
	source "$(SOURCE)/Config.in"
endef

TARGET_CFLAGS += \
	-D_GNU_SOURCE \
	-fcommon


TARGET_LDFLAGS += \
	-Wl,-rpath-link=$(STAGING_DIR)/usr/lib

CONFIGURE_ARGS += \
	--with-uci-include-path=$(STAGING_DIR)/usr/include \
	--with-libubox-include-path=$(STAGING_DIR)/usr/include \
	--with-libubus-include-path=$(STAGING_DIR)/usr/include

ifeq ($(CONFIG_EASYCWMP_DEBUG),y)
CONFIGURE_ARGS += \
	--enable-debug
endif

ifeq ($(CONFIG_EASYCWMP_DEVEL),y)
CONFIGURE_ARGS += \
	--enable-devel
endif

ifeq ($(CONFIG_EASYCWMP_BACKUP_DATA_CONFIG),y)
CONFIGURE_ARGS += \
	--enable-backupdatainconfig
endif

CONFIGURE_ARGS += \
	--enable-jsonc=1

define Package/easycwmp/conffiles
/etc/config/easycwmp
/usr/share/easycwmp/defaults
endef

# Dedicated unprivileged user for process-level network isolation.
# ip rule uidrange (installed by luci-app-zte-tr069) pins every packet
# from UID 3000 to the TR069 routing table.
define Package/easycwmp/preinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
if ! id easycwmp >/dev/null 2>&1; then
	adduser -S -u 3000 -G nogroup -h /var/empty -s /bin/false easycwmp 2>/dev/null || \
		adduser -S -u 3000 -h /var/empty -s /bin/false easycwmp 2>/dev/null || true
fi
exit 0
endef

define Package/easycwmp/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/easycwmpd $(1)/usr/sbin
ifeq ($(CONFIG_EASYCWMP_SCRIPTS_FULL),y)
	# Restricted setuid helper for optional TR069 auto-apply (root:root 4755).
	# getuid()==3000 and a fixed whitelist are enforced inside the binary.
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/zte-tr069-apply $(1)/usr/sbin/zte-tr069-apply
	chmod 4755 $(1)/usr/sbin/zte-tr069-apply
	# Unprivileged value resolver for live vendor parameters (reads the
	# root-collected /var/run/zte-tr069/vendor-live.json cache).
	$(INSTALL_BIN) ./files/zte-vendor-get $(1)/usr/sbin/zte-vendor-get
endif
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/ext/openwrt/config/easycwmp $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/init.d
ifneq ($(wildcard ./files/easycwmpd),)
	$(INSTALL_BIN) ./files/easycwmpd $(1)/etc/init.d/easycwmpd
else
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ext/openwrt/init.d/easycwmpd $(1)/etc/init.d
endif
ifeq ($(EASYCWMP_BACKUP_DATA_FILE),y)
	$(INSTALL_DIR) $(1)/etc/easycwmp
endif
ifeq ($(CONFIG_EASYCWMP_SCRIPTS_FULL),y)
	$(INSTALL_DIR) $(1)/usr/share/easycwmp/functions/
	$(CP) $(PKG_BUILD_DIR)/ext/openwrt/scripts/defaults $(1)/usr/share/easycwmp
	$(CP) $(PKG_BUILD_DIR)/ext/openwrt/scripts/functions/common/* $(1)/usr/share/easycwmp/functions/
ifeq ($(CONFIG_EASYCWMP_DATA_MODEL_TR181),y)
	$(CP) $(PKG_BUILD_DIR)/ext/openwrt/scripts/functions/tr181/* $(1)/usr/share/easycwmp/functions/
else
	$(CP) $(PKG_BUILD_DIR)/ext/openwrt/scripts/functions/tr098/* $(1)/usr/share/easycwmp/functions/
	# Operator-private parameter module (X_CT-COM_* / X_FH_*), user-selected
	# via /etc/config/tr069; only active when TR-098 is the data model.
	$(INSTALL_BIN) ./files/zte-vendor $(1)/usr/share/easycwmp/functions/zte-vendor
endif
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ext/openwrt/scripts/easycwmp.sh $(1)/usr/sbin/easycwmp-real
	$(INSTALL_BIN) ./files/easycwmp-wrapper $(1)/usr/sbin/easycwmp
	chmod +x $(1)/usr/share/easycwmp/functions/*
else
	$(INSTALL_DIR) $(1)/usr/share/easycwmp/functions/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ext/openwrt/scripts/functions/common/ipping_launch $(1)/usr/share/easycwmp/functions/ipping_launch
endif
endef

# Build the restricted setuid helper in addition to the normal autotools build.
define Build/Compile
	$(call Build/Compile/Default)
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) \
		-o $(PKG_BUILD_DIR)/zte-tr069-apply ./files/zte-tr069-apply.c \
		-I$(STAGING_DIR)/usr/include \
		-L$(STAGING_DIR)/usr/lib -luci $(TARGET_LDFLAGS)
endef

$(eval $(call BuildPackage,easycwmp))
