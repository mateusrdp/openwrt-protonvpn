include $(TOPDIR)/rules.mk

PKG_NAME:=protonvpn
# Set by CI from the git tags (scripts/version.sh); main is protected, so
# a release can't commit a bump. 0.0.0 marks a local build.
PKG_VERSION:=0.0.0
PKG_RELEASE:=1

PKG_MAINTAINER:=Mateus <mateusrdp@users.noreply.github.com>
PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

# Runtime dependencies only. In DEPENDS, the SDK would compile them all
# from source (Python, and Rust for bcrypt and cryptography) just to
# package two scripts; EXTRA_DEPENDS goes straight into the package's
# metadata, and apk mode wants a version on each. Python is only for
# Proton's login (bcrypt, 2048-bit SRP, Ed25519) and its API; connecting
# is plain sh through wgswitch, which must have profile providers (0.2.0).
# No ca-certs: it is virtual (ca-bundle, ca-certificates) and has no version,
# so "ca-certs>=0" can never be met; python3-openssl pulls it in anyway.
define Package/protonvpn
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Proton VPN for wgswitch: account, certificate and server list
  URL:=https://github.com/mateusrdp/openwrt-protonvpn
  EXTRA_DEPENDS:=wgswitch (>=0.2.0), python3-light (>=3.11), python3-urllib (>=3.11), python3-openssl (>=3.11), python3-bcrypt (>=0), python3-cryptography (>=0), gpgv2 (>=0)
  PKGARCH:=all
endef

define Package/protonvpn/description
  Signs in to a Proton VPN account (free or paid), keeps one WireGuard
  certificate with the chosen options (NetShield, Moderate NAT, NAT-PMP,
  VPN Accelerator) and offers Proton's whole server list to wgswitch as
  profiles named protonvpn.<server>. Unofficial; not affiliated with
  Proton AG.
endef

define Package/protonvpn/conffiles
/etc/config/protonvpn
endef

define Build/Compile
endef

define Package/protonvpn/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/lib/wgswitch/providers $(1)/etc/config \
		$(1)/etc/init.d $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) ./files/protonvpn.py $(1)/usr/sbin/protonvpn
	$(INSTALL_BIN) ./files/provider.sh $(1)/usr/lib/wgswitch/providers/protonvpn
	$(INSTALL_CONF) ./files/protonvpn.config $(1)/etc/config/protonvpn
	$(INSTALL_BIN) ./files/protonvpn.init $(1)/etc/init.d/protonvpn
	$(INSTALL_DATA) ./files/protonvpn.keep $(1)/lib/upgrade/keep.d/protonvpn
endef

# Upkeep every 3 h, at a minute picked per router so they don't all call
# Proton at once. Removed with the package.
define Package/protonvpn/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
mkdir -p /etc/protonvpn && chmod 700 /etc/protonvpn
if ! grep -q 'protonvpn maintain' /etc/crontabs/root 2>/dev/null; then
	echo "$$(awk 'BEGIN { srand(); print int(rand() * 60) }') */3 * * * /usr/sbin/protonvpn maintain" >> /etc/crontabs/root
	/etc/init.d/cron restart >/dev/null 2>&1
fi
exit 0
endef

define Package/protonvpn/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
sed -i '/protonvpn maintain/d' /etc/crontabs/root 2>/dev/null
/etc/init.d/cron restart >/dev/null 2>&1
exit 0
endef

$(eval $(call BuildPackage,protonvpn))
