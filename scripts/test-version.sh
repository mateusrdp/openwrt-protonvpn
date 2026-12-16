#!/bin/sh
# Tests for scripts/version.sh in a throwaway git repository. Run from the
# repository root: sh scripts/test-version.sh
set -u
V="$(cd "$(dirname "$0")" && pwd)/version.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
eq() { if [ "$1" = "$2" ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); echo "FAIL: $3: got '$1', want '$2'"; fi; }

cd "$T" && git init -q && git config user.email t@t && git config user.name t
GIT_COMMITTER_DATE='2026-12-16T09:30:00Z' git commit -q --allow-empty -m one

eq "$(sh "$V" next patch)" 0.0.1 "first patch"
eq "$(sh "$V" next minor)" 0.1.0 "first minor"
eq "$(sh "$V" next major)" 1.0.0 "first major"
eq "$(sh "$V" dev)" 0.0.0_git20261216093000 "dev before any release"

git tag v0.2.2; git tag v0.10.1; git tag v0.9.9; git tag not-a-version; git tag v1.2
eq "$(sh "$V" next patch)" 0.10.2 "patch after 0.10.1 (numeric, not text, order)"
eq "$(sh "$V" next minor)" 0.11.0 "minor resets patch"
eq "$(sh "$V" next major)" 1.0.0 "major resets both"
eq "$(sh "$V" dev)" 0.10.1_git20261216093000 "dev after the last release"
sh "$V" next huge >/dev/null 2>&1; eq $? 1 "unknown bump refused"

printf 'PKG_NAME:=x\nPKG_VERSION:=0.0.0\nPKG_RELEASE:=7\n' > Makefile
sh "$V" stamp 0.10.2 Makefile
eq "$(grep -E '^PKG_(VERSION|RELEASE)' Makefile | tr '\n' ' ')" "PKG_VERSION:=0.10.2 PKG_RELEASE:=1 " "stamp"
sh "$V" stamp 0.10.1_git20261216093000 Makefile
eq "$(sed -n 's/^PKG_VERSION:=//p' Makefile)" 0.10.1_git20261216093000 "stamp a dev version"
sh "$V" stamp 'v1.0; rm -rf /' Makefile 2>/dev/null; eq $? 1 "stamp refuses a non-version"

echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" = 0 ]
