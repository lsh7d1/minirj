include $(TOPDIR)/rules.mk

PKG_NAME:=minirj
PKG_VERSION:=1.0.0
PKG_RELEASE:=2

PKG_SOURCE_PROTO:=none
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
MINIRJ_ROOT:=$(realpath $(dir $(realpath $(CURDIR)/Makefile))/../../..)

include $(INCLUDE_DIR)/package.mk

define Package/minirj
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Ruijie 802.1X/EAP client for OpenWrt
  SOURCE:=deploy/openwrt/package
  DEPENDS:=@!BIG_ENDIAN +netifd +procd +ubus +uci
endef

define Package/minirj/conffiles
/etc/config/minirj
endef

define Package/minirj/description
  Ultra-lightweight C99 Ruijie 802.1X client for OpenWrt/ImmortalWrt.
  Zero dynamic memory allocation core with BPF-accelerated raw packet filtering.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(MINIRJ_ROOT)/core $(MINIRJ_ROOT)/shell $(PKG_BUILD_DIR)/
	$(MAKE) -C $(PKG_BUILD_DIR)/core clean
	$(MAKE) -C $(PKG_BUILD_DIR)/shell clean
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR)/core lib \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) -std=c99 -Wall -Wextra -O2 -Iinclude" \
		AR="$(TARGET_AR)"
	$(MAKE) -C $(PKG_BUILD_DIR)/shell minirj \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) -std=c99 -D_GNU_SOURCE -Wall -Wextra -O2 -Iinclude -I../core/include" \
		LDFLAGS="$(TARGET_LDFLAGS)"
endef

define Package/minirj/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/shell/minirj $(1)/usr/sbin/minirj
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) $(MINIRJ_ROOT)/deploy/openwrt/files/etc/config/minirj $(1)/etc/config/minirj
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) $(MINIRJ_ROOT)/deploy/openwrt/files/etc/init.d/minirj $(1)/etc/init.d/minirj

	$(INSTALL_DIR) $(1)/lib/netifd/proto
	$(INSTALL_BIN) $(MINIRJ_ROOT)/deploy/openwrt/files/lib/netifd/proto/minirj.sh $(1)/lib/netifd/proto/minirj.sh
	$(INSTALL_DIR) $(1)/usr/share/minirj
	$(INSTALL_DATA) $(MINIRJ_ROOT)/deploy/openwrt/files/credentials.sh $(1)/usr/share/minirj/
	$(INSTALL_DATA) $(MINIRJ_ROOT)/deploy/common/minirj-dhcp.nft $(1)/usr/share/minirj/minirj-dhcp.nft
endef

$(eval $(call BuildPackage,minirj))
