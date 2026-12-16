include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI page for Proton VPN (Network > Proton VPN)
LUCI_DEPENDS:=+luci-base +rpcd-mod-ucode +protonvpn
LUCI_PKGARCH:=all

# Set by CI from the git tags (scripts/version.sh); main is protected, so
# a release can't commit a bump. 0.0.0 marks a local build.
PKG_VERSION:=0.0.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Mateus <mateusrdp@users.noreply.github.com>
PKG_LICENSE:=GPL-3.0-or-later

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
