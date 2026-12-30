include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-f50-ctl
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

LUCI_TITLE:=F50 监控（中兴 F50 B16 状态监控、自动重拨与定时重启）
LUCI_DEPENDS:=+luci-base +ucode +ucode-mod-fs +ucode-mod-digest +ucode-mod-math +curl
LUCI_PKGARCH:=all
LUCI_URL:=https://github.com/WillLiang713/luci-app-f50-ctl
LUCI_MAINTAINER:=WillLiang713

define Package/luci-app-f50-ctl/conffiles
/etc/config/f50
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
