include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI page for Proton VPN (Network > Proton VPN)
LUCI_DEPENDS:=+luci-base +rpcd-mod-ucode +protonvpn
LUCI_PKGARCH:=all

PKG_VERSION:=0.1.0
PKG_RELEASE:=6
PKG_MAINTAINER:=Mateus <mateusrdp@users.noreply.github.com>
PKG_LICENSE:=GPL-3.0-or-later

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
