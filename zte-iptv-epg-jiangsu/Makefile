# SPDX-License-Identifier: Apache-2.0

include $(TOPDIR)/rules.mk

PKG_NAME:=zte-iptv-epg-jiangsu
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=OpenWrt ZTE Port <dev@openwrt.org>
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=files/mpegts.LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/zte-iptv-epg-jiangsu
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Jiangsu Telecom IPTV portal playlist / EPG fetcher and web player for zte-iptv-msd
  # The portal auth chain uses the existing router-side ITV IPoE session
  # (zte_iptv_wan / br-iptv / pon.<vlan>); no extra macvlan or udhcpc needed.
  DEPENDS:=+luci-app-zte-iptv +zte-iptv-msd +ucode +ucode-mod-fs +ucode-mod-uci \
	+curl +openssl-util +ip-full
  CONFLICTS:=zte-iptv-epg-shanghai
endef

define Package/zte-iptv-epg-jiangsu/description
  Optional Jiangsu Telecom IPTV extension for zte-iptv-msd. Replicates the
  set-top box portal authentication chain (CTCGetAuthInfo + 3DES
  /uploadAuthInfo -> getServiceList -> EPG frameset_builder -> prevue_list),
  builds an M3U playlist from the official channel table and optionally an
  XMLTV programme guide from the official EPG, and serves a self-hosted
  mpegts.js web player. Kept as a separate package so the core
  zte-iptv-msd package stays GPL-2.0-only.
endef

define Package/zte-iptv-epg-jiangsu/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/zte-iptv-playlist $(1)/usr/libexec/zte-iptv-playlist
	$(INSTALL_DATA) ./files/zte-iptv-playlist.uc $(1)/usr/libexec/zte-iptv-playlist.uc
	$(INSTALL_DIR) $(1)/usr/share/zte-iptv-msd
	$(INSTALL_DATA) ./files/player.html $(1)/usr/share/zte-iptv-msd/player.html
	$(INSTALL_DATA) ./files/mpegts.min.js $(1)/usr/share/zte-iptv-msd/mpegts.min.js
	$(INSTALL_DATA) ./files/mpegts.LICENSE $(1)/usr/share/zte-iptv-msd/mpegts.LICENSE
	$(INSTALL_DATA) ./files/gbk2uni.bin $(1)/usr/share/zte-iptv-msd/gbk2uni.bin
	$(INSTALL_DATA) ./files/extra-channels.txt $(1)/usr/share/zte-iptv-msd/extra-channels.txt
	$(INSTALL_DATA) ./files/channel-order.txt $(1)/usr/share/zte-iptv-msd/channel-order.txt
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/90-zte-iptv-epg-jiangsu $(1)/etc/uci-defaults/90-zte-iptv-epg-jiangsu
	$(INSTALL_DIR) $(1)/www
	ln -sf /var/run/zte-iptv-msd/epg_jiangsu.xml $(1)/www/epg_jiangsu.xml
endef

$(eval $(call BuildPackage,zte-iptv-epg-jiangsu))
