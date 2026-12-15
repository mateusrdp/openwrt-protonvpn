#!/bin/sh
# protonvpn-trial: try protonvpn on the router you rely on, with a way back.
#
#   sh protonvpn-trial.sh install [--offline] [DIR]   save, then install
#   sh protonvpn-trial.sh save [--force] [--offline [DIR]]   just save
#   sh protonvpn-trial.sh undo [--purge]   put the router back (works offline)
#   sh protonvpn-trial.sh report    diagnostics to share (keys and username removed)
#
# install uses the .apk files in DIR (default: this script's folder) and
# downloads the rest: the wgswitch/protonvpn feeds are added if missing,
# wgswitch is upgraded. --offline downloads nothing: every package must be in
# DIR or installed already, and save then takes the current wgswitch .apk
# files from DIR (without them, undo can't put wgswitch back).
# undo --purge also signs out and deletes the Proton key.
#
# Not part of a package on purpose: it must exist before protonvpn is
# installed and keep working after it is removed. Saved state goes to
# /mnt/data/protonvpn-trial if /mnt/data exists, else /root/protonvpn-trial
# (TRIAL_DIR overrides).
# Get it: wget -O protonvpn-trial.sh https://raw.githubusercontent.com/mateusrdp/openwrt-protonvpn/develop/tools/protonvpn-trial.sh
set -u
umask 077

DIR="${TRIAL_DIR:-}"
if [ -z "$DIR" ]; then
    if [ -d /mnt/data ]; then DIR=/mnt/data/protonvpn-trial; else DIR=/root/protonvpn-trial; fi
fi
ETCD="${TRIAL_ETC:-/etc}"
RELEASES="${TRIAL_RELEASES:-https://github.com/mateusrdp/openwrt-wgswitch/releases/download}"
PAGES="${TRIAL_PAGES:-https://mateusrdp.github.io}"
NEED_KB=30000   # protonvpn plus Python and its crypto modules, with some margin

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

# newest .apk in $1 for package $2 (empty if none)
local_apk() {
    for _la in "$1/$2"-[0-9]*.apk; do [ -e "$_la" ] && echo "$_la"; done | tail -n 1
}

# add_feed <name>: the project's signed apk feed, unless already configured
add_feed() {
    _fu="$PAGES/openwrt-$1"
    grep -qs "$_fu/packages.adb" "$ETCD/apk/repositories" "$ETCD"/apk/repositories.d/*.list && return 0
    mkdir -p "$ETCD/apk/keys" "$ETCD/apk/repositories.d"
    wget -q -O "$ETCD/apk/keys/$1.pem.tmp" "$_fu/$1.pem" || { rm -f "$ETCD/apk/keys/$1.pem.tmp"; return 1; }
    mv "$ETCD/apk/keys/$1.pem.tmp" "$ETCD/apk/keys/$1.pem"
    echo "$_fu/packages.adb" > "$ETCD/apk/repositories.d/$1.list"
    say "added the $1 feed"
}

# WireGuard keys, the Proton username and global IPv6 addresses never leave
# the router in a report
redact() {
    sed -e 's#[A-Za-z0-9+/]\{42,43\}=#<key>#g' \
        -e 's/"username": *"[^"]*"/"username": "<user>"/g' \
        -e 's/signed in to Proton as .*/signed in to Proton as <user>/' \
        -e 's/[23][0-9a-fA-F]\{3\}:[0-9a-fA-F:]\{2,\}[0-9a-fA-F]/<ipv6>/g'
}

cmd_save() {
    _force=0; _off=0; _src=
    for _a in "$@"; do
        case "$_a" in --force) _force=1 ;; --offline) _off=1 ;; *) _src=$_a ;; esac
    done
    _src=${_src:-$(dirname "$0")}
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
    # from its GitHub release (or DIR with --offline); undo then needs no internet
    for _p in "wgswitch $_v" "luci-app-wgswitch $_lv"; do
        # shellcheck disable=SC2086 # name and version, split on purpose
        set -- $_p
        [ $# = 2 ] || continue
        if [ "$_off" = 1 ]; then
            cp "$_src/$1-$2.apk" "$DIR/apk/" 2>/dev/null \
                || say "warning: no $1-$2.apk in $_src, so undo can't put $1 back to $2"
        else
            wget -q -O "$DIR/apk/$1-$2.apk" "$RELEASES/v${2%-r*}/$1-$2.apk" \
                || { rm -f "$DIR/apk/$1-$2.apk"; die "cannot download $1 $2 from $RELEASES/v${2%-r*} ('--offline' skips it)"; }
        fi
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

cmd_install() {
    _io=0; [ "${1:-}" = "--offline" ] && { _io=1; shift; }
    _is="${1:-$(dirname "$0")}"
    [ -d "$_is" ] || die "no such directory: $_is"
    _free=$(df -Pk / 2>/dev/null | awk 'NR == 2 { print $4 }')
    [ "${_free:-0}" -ge "$NEED_KB" ] || die "only ${_free:-?} KB free on /; protonvpn and Python need about $((NEED_KB / 1000)) MB"
    _wa=$(local_apk "$_is" wgswitch); _wl=$(local_apk "$_is" luci-app-wgswitch)
    _pa=$(local_apk "$_is" protonvpn); _pl=$(local_apk "$_is" luci-app-protonvpn)

    if [ -f "$DIR/state" ]; then
        say "going back to the state saved on $(state_get saved)"
    elif [ "$_io" = 1 ]; then
        cmd_save --offline "$_is"
    else
        cmd_save
    fi

    # feeds and indexes first: a failure here leaves everything as it was
    if [ "$_io" = 0 ]; then
        add_feed wgswitch || die "cannot add the wgswitch feed ('--offline' installs from $_is only)"
        if [ -z "$_pa" ]; then
            add_feed protonvpn || die "protonvpn isn't on its feed yet: put protonvpn-*.apk and luci-app-protonvpn-*.apk (CI's \"feed\" artifact) in $_is"
        fi
        apk update || die "apk update failed"
    elif [ -z "$_pa" ]; then
        die "--offline needs protonvpn-*.apk in $_is"
    fi

    # wgswitch (protonvpn needs >= 0.2.0): its .apk files here, else the feed
    if [ -n "$_wa" ]; then
        say "installing $(basename "$_wa")${_wl:+ and $(basename "$_wl")}"
        apk add --allow-untrusted "$_wa" ${_wl:+"$_wl"} || die "wgswitch install failed; nothing else changed"
    elif [ "$_io" = 0 ]; then
        set -- wgswitch
        [ -z "$(pkg_version luci-app-wgswitch)" ] || set -- "$@" luci-app-wgswitch
        say "upgrading $* from the feed"
        apk upgrade "$@" || die "wgswitch upgrade failed; nothing else changed"
    fi

    if [ -n "$_pa" ]; then
        say "installing $(basename "$_pa")${_pl:+ and $(basename "$_pl")}"
        apk add --allow-untrusted "$_pa" ${_pl:+"$_pl"} || die "protonvpn install failed; 'sh $0 undo' goes back"
    else
        say "installing protonvpn and luci-app-protonvpn from the feed"
        apk add protonvpn luci-app-protonvpn || die "protonvpn install failed; 'sh $0 undo' goes back"
    fi
    say "installed. Sign in on LuCI > Network > Proton VPN. Going back: sh $0 undo"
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
        # whatever save managed to keep (--offline may have missed some)
        set --
        for _f in "$DIR/apk/wgswitch-$_sv.apk" ${_sl:+"$DIR/apk/luci-app-wgswitch-$_sl.apk"}; do
            if [ -f "$_f" ]; then set -- "$@" "$_f"; else say "warning: $(basename "$_f") wasn't saved, so it stays as it is"; fi
        done
        if [ $# -gt 0 ]; then
            say "putting wgswitch back to $_sv"
            apk add --allow-untrusted "$@" || die "could not reinstall wgswitch $_sv; the VPN is off and traffic goes out directly"
            _pinned=1
        fi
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
    install) cmd_install "$@" ;;
    save) cmd_save "$@" ;;
    undo) cmd_undo "$@" ;;
    report) cmd_report ;;
    *) sed -n '2,24s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
