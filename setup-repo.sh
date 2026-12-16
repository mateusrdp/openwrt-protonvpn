#!/bin/sh
# =============================================================================
# setup-repo.sh - create github.com/mateusrdp/openwrt-protonvpn
# with its settings. No files needed: run it from anywhere, once.
#
#   sh setup-repo.sh
#
# Needs: gh (logged in as the owner: `gh auth login`), openssl.
# Every step checks what's already done, so it's safe to re-run.
#
#   1. public repo with a README and the GPL-3.0 licence (the login code is a
#      port of Proton's GPL-3.0 python-proton-core)
#   2. apk signing key, created in ~/.config/openwrt-protonvpn/ (back it up!),
#      stored as the repo secret APK_SIGN_KEY; only its PUBLIC half is
#      committed, as keys/protonvpn.pem
#   3. GitHub Pages deployed by Actions (the apk feed), from main and v* tags
#   4. merge commits only, branches kept after merge (develop is long-lived)
#   5. main protected: pull requests only, CI jobs "checks" and "build" must
#      pass, no force-push or deletion (you can still merge)
#   6. secret scanning + push protection; Actions token read-only by default
#   7. link to add the repo to the Claude GitHub App, so Claude can push the
#      contents as a pull request
# =============================================================================
set -eu
REPO="${REPO:-mateusrdp/openwrt-protonvpn}"
KEY_DIR="$HOME/.config/openwrt-protonvpn"
KEY="$KEY_DIR/signing-key.pem"
PUB_PATH="keys/protonvpn.pem"
CHECKS='["checks", "build"]'

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
api() { gh api -H "Accept: application/vnd.github+json" "$@"; }

for c in gh openssl; do command -v "$c" >/dev/null 2>&1 || die "missing tool: $c"; done
gh auth status >/dev/null 2>&1 || die "gh is not logged in - run: gh auth login"

say "1/7 repository $REPO"
if gh repo view "$REPO" >/dev/null 2>&1; then
    echo "exists"
else
    gh repo create "$REPO" --public --add-readme --license gpl-3.0 \
        --description "Proton VPN for OpenWrt: wgswitch add-on with Proton login, server list and WireGuard options" >/dev/null
    echo "created https://github.com/$REPO"
fi

say "2/7 apk signing key"
if [ -f "$KEY" ]; then
    echo "using existing $KEY"
else
    mkdir -p "$KEY_DIR"; chmod 700 "$KEY_DIR"
    ( umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$KEY" )
    echo "created $KEY - BACK IT UP. Losing it means re-keying every router that uses the feed."
fi
gh secret set APK_SIGN_KEY --repo "$REPO" < "$KEY"
pub=$(openssl ec -in "$KEY" -pubout 2>/dev/null)
printf '%s\n' "$pub" | grep -q 'BEGIN PUBLIC KEY' || die "public key export failed"
current=$(api "repos/$REPO/contents/$PUB_PATH" --jq .content 2>/dev/null | tr -d '\n' | openssl base64 -d -A 2>/dev/null || true)
if [ -z "$current" ]; then
    api -X PUT "repos/$REPO/contents/$PUB_PATH" -f message="Add the apk feed's public signing key" \
        -f content="$(printf '%s\n' "$pub" | openssl base64 -A)" >/dev/null
    echo "committed the public key as $PUB_PATH (secret APK_SIGN_KEY set)"
elif [ "$current" = "$pub" ]; then
    echo "$PUB_PATH matches the key (secret APK_SIGN_KEY set)"
else
    die "$PUB_PATH in the repo doesn't match $KEY - restore the original key file, or replace $PUB_PATH by pull request"
fi

say "3/7 GitHub Pages for the apk feed"
api -X POST "repos/$REPO/pages" -f build_type=workflow >/dev/null 2>&1 \
    || api -X PUT "repos/$REPO/pages" -f build_type=workflow >/dev/null
# The feed is deployed from v* tags; the github-pages environment only allows
# the default branch unless told otherwise.
api -X PUT "repos/$REPO/environments/github-pages" --input - >/dev/null <<'JSON'
{ "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
JSON
api -X POST "repos/$REPO/environments/github-pages/deployment-branch-policies" -f name='v*' -f type=tag >/dev/null 2>&1 || true
api -X POST "repos/$REPO/environments/github-pages/deployment-branch-policies" -f name=main -f type=branch >/dev/null 2>&1 || true
echo "Pages source: GitHub Actions, deployable from main and v* tags"

say "4/7 merge settings"
# develop is long-lived and merged into main to release: keep it after the
# merge, and merge with a merge commit so develop and main share history
# (a squash merge leaves develop's commits "unmerged" forever).
api -X PATCH "repos/$REPO" \
    -F allow_merge_commit=true -F allow_squash_merge=false -F allow_rebase_merge=false \
    -F delete_branch_on_merge=false -F allow_auto_merge=true -F allow_update_branch=true \
    -F has_wiki=false -F has_projects=false >/dev/null
echo "merge commits only, branches kept after merge"

say "5/7 protect main"
api -X PUT "repos/$REPO/branches/main/protection" --input - >/dev/null <<EOF
{
  "required_status_checks": { "strict": true, "contexts": $CHECKS },
  "enforce_admins": false,
  "required_pull_request_reviews": { "required_approving_review_count": 0, "dismiss_stale_reviews": true },
  "restrictions": null,
  "required_linear_history": false,
  "required_conversation_resolution": true,
  "allow_force_pushes": false,
  "allow_deletions": false
}
EOF
echo "main: pull requests only, CI ($CHECKS) must pass, no force-push or deletion"

say "6/7 secret scanning, push protection, Actions token"
if api -X PATCH "repos/$REPO" --input - >/dev/null 2>&1 <<'EOF'
{ "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" } } }
EOF
then echo "secret scanning + push protection enabled"
else echo "could not enable secret scanning (Settings > Code security) - continuing"; fi
api -X PUT "repos/$REPO/actions/permissions/workflow" \
    -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false >/dev/null
echo "default Actions token: read-only; jobs that need more ask for it"

say "7/7 Claude GitHub App"
URL="https://github.com/apps/claude/installations/new"
echo "Add $REPO to the Claude app ('Only select repositories'):"
echo "  $URL"
( command -v xdg-open >/dev/null 2>&1 && xdg-open "$URL" ) >/dev/null 2>&1 \
    || ( command -v open >/dev/null 2>&1 && open "$URL" ) >/dev/null 2>&1 || true

cat <<EOF

Done: https://github.com/$REPO
Keep $KEY backed up and private.
Then tell Claude the repo is ready: it attaches the repo and opens a pull
request with the contents (docs, probe tools, CI, apk feed pipeline).
EOF
