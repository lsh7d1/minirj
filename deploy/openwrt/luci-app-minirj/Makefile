include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-minirj
PKG_VERSION:=1.0.0
PKG_RELEASE:=2

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
MINIRJ_ROOT:=$(realpath $(dir $(realpath $(CURDIR)/Makefile))/../../..)

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-minirj
	SECTION:=luci
	CATEGORY:=LuCI
	SUBMENU:=3. Applications
	TITLE:=LuCI support for MiniRJ
	PKGARCH:=all
	SOURCE:=deploy/openwrt/luci-app-minirj
	DEPENDS:=@!BIG_ENDIAN +minirj +luci-base +rpcd +rpcd-mod-file +jsonfilter +jshn +logd
endef

define Package/luci-app-minirj/description
 LuCI configuration page for the MiniRJ 802.1X/EAP client.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/luci-app-minirj/install
	$(INSTALL_DIR) $(1)/usr/share/minirj
	$(INSTALL_BIN) $(MINIRJ_ROOT)/deploy/openwrt/files/report $(1)/usr/share/minirj/
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) $(MINIRJ_ROOT)/deploy/openwrt/files/usr/share/luci/menu.d/luci-app-minirj.json $(1)/usr/share/luci/menu.d/
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) $(MINIRJ_ROOT)/deploy/openwrt/files/usr/share/rpcd/acl.d/luci-app-minirj.json $(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view
	$(INSTALL_DATA) $(MINIRJ_ROOT)/deploy/openwrt/files/www/luci-static/resources/view/minirj.js $(1)/www/luci-static/resources/view/
endef

$(eval $(call BuildPackage,luci-app-minirj))
