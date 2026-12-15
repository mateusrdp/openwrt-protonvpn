#!/bin/sh
# =============================================================================
# wgswitch profile provider for Proton VPN
# (installed as /usr/lib/wgswitch/providers/protonvpn; contract: wgswitch
# README, "Profile providers").
#
#   list                 the starred servers (uci protonvpn.main.favourite):
#                        what wgswitch tests by default and fails over to
#   render <id> <file>   that server's WireGuard config, built from the
#                        server index and this router's key
#
# POSIX sh, no Python: wgswitch calls this on every connect, test and
# failover, and it must work before the Proton API is reachable (boot, or
# DNS going through a dead tunnel). Everything it needs is kept by the
# `protonvpn` helper in /etc/protonvpn.
# =============================================================================
ETC="${PROTONVPN_ETC:-/etc/protonvpn}"
INDEX="$ETC/servers.tsv"
WG_KEY="$ETC/wg.key"

die() { printf '%s\n' "$*" >&2; exit 1; }

case "${1:-}" in
    list)
        [ -f "$INDEX" ] || exit 0
        # Only ids that still exist: Proton retires machines now and then.
        uci -q get protonvpn.main.favourite 2>/dev/null | tr ' ' '\n' | while read -r _id; do
            [ -n "$_id" ] && awk -F '\t' -v id="$_id" '$1 == id { print id; exit }' "$INDEX"
        done
        ;;
    render)
        _id=${2:-}; _out=${3:-}
        if [ -z "$_id" ] || [ -z "$_out" ]; then die "usage: render <id> <file>"; fi
        [ -r "$WG_KEY" ] || die "no Proton VPN key yet: sign in on the Proton VPN page"
        [ -r "$INDEX" ] || die "no Proton server list yet: sign in on the Proton VPN page"
        _line=$(awk -F '\t' -v id="$_id" '$1 == id { print; exit }' "$INDEX")
        [ -n "$_line" ] || die "unknown Proton server '$_id' (the server list may have changed)"
        _ip=$(printf '%s' "$_line" | cut -f2); _pub=$(printf '%s' "$_line" | cut -f3)
        # Proton's fixed WireGuard template (doc/PROTON_API.md section 7).
        # DNS is left out: wgswitch ignores it and DNS stays the router's.
        # The file was created 0600 by wgswitch; the key is read from a 0600
        # file and written straight into it, never printed.
        {
            printf '[Interface]\nPrivateKey = '
            cat "$WG_KEY"
            printf 'Address = 10.2.0.2/32\n\n[Peer]\n# %s\nPublicKey = %s\n' "$_id" "$_pub"
            printf 'AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s:51820\nPersistentKeepalive = 25\n' "$_ip"
        } > "$_out" || die "cannot write $_out"
        ;;
    *) die "usage: $0 list | render <id> <file>" ;;
esac
