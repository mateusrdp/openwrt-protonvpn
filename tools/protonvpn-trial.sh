#!/bin/sh
# protonvpn-trial: try protonvpn on the router you rely on, with a way back.
#
#   sh protonvpn-trial.sh save      before installing anything
#   sh protonvpn-trial.sh undo      put the router back (works offline)
#   sh protonvpn-trial.sh undo --purge   also sign out and delete the Proton key
#   sh protonvpn-trial.sh report    diagnostics to share (keys and username removed)
#
# Not part of a package on purpose: it must exist before protonvpn is
# installed and keep working after it is removed. Keep it next to its saved
# state (default /mnt/data/protonvpn-trial if /mnt/data exists, else
# /root/protonvpn-trial; override with TRIAL_DIR).
set -u
umask 077

DIR="${TRIAL_DIR:-}"
if [ -z "$DIR" ]; then
    if [ -d /mnt/data ]; then DIR=/mnt/data/protonvpn-trial; else DIR=/root/protonvpn-trial; fi
fi
ETCD="${TRIAL_ETC:-/etc}"
RELEASES="${TRIAL_RELEASES:-https://github.com/mateusrdp/openwrt-wgswitch/releases/download}"

say() { echo "trial: $*"; }
die() { echo "trial: $*" >&2; exit 1; }

# installed version of a package (e.g. 0.1.4-r1), empty if not installed
pkg_version() {
    apk list --installed "$1" 2>/dev/null | sed -n "s/^$1-\([0-9][^ ]*\) .*/\1/p" | head -n 1
}

# one field of `wgswitch status --json` (strings unquoted, booleans as-is)
wgs_field() {
    wgswitch status --json 2>/dev/null | sed -n "s/.*\"$1\": *\"\{0,1\}\([^\",}]*\).*/\1/p"
}

state_get() { sed -n "s/^$1=//p" "$DIR/state" 2>/dev/null; }

# WireGuard keys, the Proton username and global IPv6 addresses never leave
# the router in a report
redact() {
    sed -e 's#[A-Za-z0-9+/]\{42,43\}=#<key>#g' \
        -e 's/"username": *"[^"]*"/"username": "<user>"/g' \
        -e 's/signed in to Proton as .*/signed in to Proton as <user>/' \
        -e 's/[23][0-9a-fA-F]\{3\}:[0-9a-fA-F:]\{2,\}[0-9a-fA-F]/<ipv6>/g'
}

cmd_save() {
    _force=0; [ "${1:-}" = "--force" ] && _force=1
    if [ "$_force" = 0 ]; then
        [ ! -f "$DIR/state" ] || die "already saved in $DIR on $(state_get saved); 'save --force' replaces it"
        # once protonvpn is in, the current state is no longer the one to go back to
        [ -z "$(pkg_version protonvpn)" ] || die "protonvpn is already installed; 'save --force' saves this state anyway"
    fi
    _v=$(pkg_version wgswitch); _lv=$(pkg_version luci-app-wgswitch)
    [ -n "$_v" ] || die "wgswitch is not installed"
    mkdir -p "$DIR/apk" || die "cannot create $DIR"
    chmod 700 "$DIR"
    rm -f "$DIR"/apk/*.apk
    # the feed only serves the newest version, so the installed one comes
    # from its GitHub release; undo then needs no internet
    for _p in "wgswitch $_v" "luci-app-wgswitch $_lv"; do
        # shellcheck disable=SC2086 # name and version, split on purpose
        set -- $_p
        [ $# = 2 ] || continue
        wget -q -O "$DIR/apk/$1-$2.apk" "$RELEASES/v${2%-r*}/$1-$2.apk" \
            || { rm -f "$DIR/apk/$1-$2.apk"; die "cannot download $1 $2 from $RELEASES/v${2%-r*}"; }
    done
    sysupgrade -b "$DIR/backup.tar.gz" >/dev/null 2>&1 || say "warning: no full config backup (sysupgrade -b failed)"
    {
        echo "saved=$(date '+%F %T')"
        echo "wgswitch=$_v"
        echo "luci=$_lv"
        echo "enabled=$(wgs_field enabled)"
        echo "profile=$(wgs_field profile)"
    } > "$DIR/state"
    say "saved to $DIR: wgswitch $_v, VPN $(state_get enabled) $(state_get profile)"
    say "undo with: sh $0 undo"
    [ -f "$DIR/backup.tar.gz" ] && say "last resort, restores every config file: sysupgrade -r $DIR/backup.tar.gz && reboot (the backup holds keys; don't share it)"
    return 0
}

cmd_report() {
    mkdir -p "$DIR" || die "cannot create $DIR"
    _r="$DIR/report-$(date +%Y%m%d-%H%M%S).txt"
    {
        echo "== protonvpn-trial report $(date '+%F %T')"
        echo "== packages"
        apk list --installed 2>/dev/null \
            | grep -E '^(wgswitch|luci-app-wgswitch|protonvpn|luci-app-protonvpn|python3-light|python3-cryptography|python3-bcrypt|gpgv2?)-'
        echo "== saved state"; cat "$DIR/state" 2>/dev/null
        echo "== wgswitch status"; wgswitch status
        echo "== wgswitch list"; wgswitch list
        echo "== protonvpn status"; command -v protonvpn >/dev/null && protonvpn status
        echo "== addresses and routes"; ip -br addr; ip route; ip -6 route
        echo "== wireguard"; wg show all
        echo "== cron"; grep -E 'protonvpn|wgswitch' "$ETCD/crontabs/root"
        echo "== space"; df -h / /overlay /tmp
        echo "== log"; logread | grep -E 'wgswitch|protonvpn|rpcd|netifd|wireguard' | tail -n 300
    } 2>&1 | redact > "$_r"
    say "report: $_r"
}

cmd_undo() {
    _purge=0; [ "${1:-}" = "--purge" ] && _purge=1
    [ -f "$DIR/state" ] || say "nothing saved in $DIR: leaving wgswitch's version and profile as they are"
    cmd_report
    _sv=$(state_get wgswitch); _sl=$(state_get luci); _sen=$(state_get enabled); _sp=$(state_get profile)

    # 1. off any Proton profile first: from here on traffic goes out directly
    _p=$(wgs_field profile)
    case "$_p" in
        protonvpn.*)
            say "disconnecting from $_p"
            wgswitch disconnect || say "warning: wgswitch disconnect failed; if clients have no internet, turn VPN routing off upstream"
            ;;
    esac

    # 2. remove protonvpn; apk also drops the Python packages it pulled in
    if [ "$_purge" = 1 ] && command -v protonvpn >/dev/null; then
        say "signing out of Proton and deleting the key"
        protonvpn reset || say "warning: couldn't revoke the certificate; delete it in Proton's dashboard"
    fi
    _rm=
    for _n in luci-app-protonvpn protonvpn; do [ -z "$(pkg_version "$_n")" ] || _rm="$_rm $_n"; done
    if [ -n "$_rm" ]; then
        say "removing$_rm"
        # shellcheck disable=SC2086 # one word per package
        apk del $_rm || die "apk del failed; the VPN is off, so the router is otherwise back to normal"
    fi
    [ "$_purge" = 0 ] || rm -rf "$ETCD/protonvpn"

    # 3. wgswitch back to the saved version, from the packages saved with it
    _pinned=0
    if [ -n "$_sv" ] && [ "$(pkg_version wgswitch)" != "$_sv" ]; then
        say "putting wgswitch back to $_sv"
        set -- "$DIR/apk/wgswitch-$_sv.apk"
        [ -z "$_sl" ] || set -- "$@" "$DIR/apk/luci-app-wgswitch-$_sl.apk"
        apk add --allow-untrusted "$@" || die "could not reinstall wgswitch $_sv; the VPN is off and traffic goes out directly"
        _pinned=1
    fi

    # 4. back on the saved profile, unless it was a Proton one or the VPN was off
    case "$_sen:$_sp" in
        true:protonvpn.*|true:) ;;
        true:*)
            if [ "$(wgs_field enabled)" != true ] || [ "$(wgs_field profile)" != "$_sp" ]; then
                say "reconnecting to $_sp"
                wgswitch connect "$_sp" || say "warning: couldn't reconnect to $_sp; the VPN stays off and traffic goes out directly"
            fi
            ;;
    esac

    say "done: wgswitch $(pkg_version wgswitch), VPN enabled=$(wgs_field enabled) profile=$(wgs_field profile)"
    [ "$_pinned" = 0 ] || say "wgswitch is held at $_sv; 'apk add wgswitch luci-app-wgswitch' follows the feed again"
    [ "$_purge" = 1 ] || [ ! -d "$ETCD/protonvpn" ] \
        || say "$ETCD/protonvpn is kept (sign-in and key), so trying again issues no new certificate; 'undo --purge' removes it"
    return 0
}

_cmd="${1:-}"; [ $# -gt 0 ] && shift
case "$_cmd" in
    save) cmd_save "$@" ;;
    undo) cmd_undo "$@" ;;
    report) cmd_report ;;
    *) sed -n '2,13s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
