#!/bin/sh
# Package versions come from git tags, not from the Makefiles: main is
# protected, so a release can't commit a version bump. CI writes the version
# into the Makefiles of its own checkout just before building.
#
#   version.sh next <major|minor|patch>   next release, from the last vX.Y.Z tag
#   version.sh dev                        test build: <last release>_git<commit time>
#   version.sh stamp <version> <Makefile...>   write PKG_VERSION, PKG_RELEASE:=1
#
# apk orders "_git" after the plain version and before the next one
# (0.2.2 < 0.2.2_git20261216093000 < 0.2.3), so a test build upgrades the
# last release and the next release upgrades the test build.
set -eu

die() { echo "version.sh: $*" >&2; exit 1; }

# last released X.Y.Z (0.0.0 before the first release); needs the tags
# fetched (actions/checkout with fetch-depth: 0)
last() {
    git tag -l 'v*' | sed -n 's/^v\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' \
        | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1 | grep . || echo 0.0.0
}

case "${1:-}" in
    next)
        IFS=. read -r _ma _mi _pa <<EOF
$(last)
EOF
        case "${2:-}" in
            major) echo "$((_ma + 1)).0.0" ;;
            minor) echo "$_ma.$((_mi + 1)).0" ;;
            patch) echo "$_ma.$_mi.$((_pa + 1))" ;;
            *) die "next needs major, minor or patch (got '${2:-}')" ;;
        esac
        ;;
    dev)
        # commit time, not build time: rebuilding one commit gives one version
        echo "$(last)_git$(TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S --format=%cd)"
        ;;
    stamp)
        _v=${2:-}; shift 2 2>/dev/null || die "stamp needs a version and Makefiles"
        printf '%s' "$_v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(_git[0-9]+)?$' || die "not a version: '$_v'"
        [ $# -gt 0 ] || die "stamp needs Makefiles"
        for _mk in "$@"; do
            grep -q '^PKG_VERSION:=' "$_mk" || die "no PKG_VERSION in $_mk"
            sed -i "s/^PKG_VERSION:=.*/PKG_VERSION:=$_v/; s/^PKG_RELEASE:=.*/PKG_RELEASE:=1/" "$_mk"
        done
        ;;
    *) sed -n '2,13s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
