#!/bin/sh
# =============================================================================
# dev-setup.sh - prepare a working copy for development (humans and Claude).
#
# Runs at the start of every Claude Code session (SessionStart hook in
# .claude/settings.json); run it by hand after any fresh clone. Idempotent and
# never fails the session: missing tools are reported, not fatal.
#
#   1. activates the secret-guard pre-commit hook. core.hooksPath is per-clone
#      git config, so a fresh clone does NOT have it until this runs
#   2. checks the tools the local checks need. Installs missing ones with apt
#      ONLY when already root (a disposable sandbox); never uses sudo.
# =============================================================================
cd "$(git rev-parse --show-toplevel 2>/dev/null || dirname "$0")" || exit 0

git config core.hooksPath .githooks 2>/dev/null
chmod +x .githooks/pre-commit scripts/*.sh setup-repo.sh probe/*.py 2>/dev/null

need=
for t in shellcheck jq gpgv; do command -v "$t" >/dev/null 2>&1 || need="$need $t"; done
if [ -n "$need" ] && [ "$(id -u)" = 0 ] && command -v apt-get >/dev/null 2>&1; then
    # shellcheck disable=SC2086  # $need is a word list on purpose
    { apt-get install -y -q $need || { apt-get update -q && apt-get install -y -q $need; }; } >/dev/null 2>&1
fi

missing=
for t in shellcheck jq gpgv python3; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
python3 -c 'import bcrypt, cryptography' 2>/dev/null || missing="$missing python3-bcrypt/python3-cryptography"
if [ "$(git config core.hooksPath)" = .githooks ]; then hook=active; else hook=NOT-ACTIVE; fi
echo "dev-setup: secret-guard hook $hook"
[ -z "$missing" ] || echo "dev-setup: missing for the local checks:$missing"
exit 0
