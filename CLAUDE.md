# CLAUDE.md - working in openwrt-protonvpn

Proton VPN add-on for wgswitch (github.com/mateusrdp/openwrt-wgswitch): logs
in to Proton, keeps one persistent WireGuard certificate, builds the server
list and hands wgswitch the servers to connect to. wgswitch does all tunnel
work (connect, tests, health, kill switch, hook).

## Hard rules

1. **Never handle the owner's Proton credentials.** Don't ask for, read or
   log a username, password, 2FA code, token, `session.json`, `key.pem` or
   `.conf` file. Live API calls are run by the owner with `probe/`; you get
   their sanitised reports. `.claude/settings.json` denies reading these.
2. **Never commit secrets.** No `.conf` files, keys, tokens or probe reports.
   Docs use placeholders (`<your-private-key>`). `scripts/check-secrets.sh`
   enforces this (pre-commit hook + CI over the whole history). If it blocks
   something, remove it; never weaken the scanner or bypass the hook.
3. **`doc/PROTON_API.md` is the API contract.** Every fact the code relies on
   is recorded there with how it was established. Change code and contract
   together. When Proton breaks something, use the `proton-api-check` skill.
4. **Respect Proton's limits.** Certificates are rate-limited (code 2028):
   issue only on settings changes and scheduled renewal, never per connect.
5. **Generic package.** Nothing specific to one person's network goes here.
6. Router code: POSIX sh for BusyBox ash (no bashisms, no `local`) and
   Python 3 using only OpenWrt-packaged modules (`python3-light`,
   `python3-bcrypt`, `python3-cryptography`; `gpgv` for the modulus).
   Secrets reach `wg` only through 0600 files on tmpfs, removed at once,
   and never reach stdout, stderr or syslog.

## How work flows

- `scripts/dev-setup.sh` runs at session start. If it reports the hook as
  NOT-ACTIVE, stop and fix that before committing.
- **All work is committed and pushed to `develop`** (owner's decision).
  Run the checks below first; CI (`ci.yml`) runs on every push to develop.
- **`main` is the release branch.** The owner merges develop into main
  (pull request; CI must pass), then runs `release.yml` by hand.
- **Never push to `main`, merge, create tags or releases, or touch repo
  secrets.**

## Before every commit

```sh
sh scripts/check-secrets.sh --all
sh scripts/test-version.sh
shellcheck -s sh scripts/*.sh setup-repo.sh .githooks/pre-commit protonvpn/files/provider.sh tools/protonvpn-trial.sh
python3 -I -m py_compile probe/*.py protonvpn/files/protonvpn.py tests/run.py
python3 -I probe/selftest.py <python-proton-core checkout>   # SRP + key derivation, both implementations
python3 -I tests/run.py <python-proton-core checkout>        # router side against a fake Proton API
```

New router behaviour gets a test in `tests/run.py` (extend its fake Proton
API as needed). CI also syntax-checks the LuCI view and compiles the rpcd
ucode plugin.

## Layout

```
doc/PROTON_API.md            the API contract: verified facts, measurements, open questions
doc/proton-api-shapes.json   response structure baseline (from probe/run-all.py)
probe/                       live API test scripts the owner runs (see probe/README.md)
.claude/skills/proton-api-check/   procedure for analysing a Proton API change
protonvpn/files/protonvpn.py     /usr/sbin/protonvpn: login, server list, certificate, key rotation
protonvpn/files/provider.sh      wgswitch profile provider (sh; renders configs, no Python)
protonvpn/files/protonvpn.{config,init,keep}   uci defaults, boot upkeep, sysupgrade keep list
luci-app-protonvpn/          LuCI page (view/protonvpn/main.js), rpcd ucode plugin for sign-in, ACL, menu
tests/run.py                 offline tests: fake Proton API (real SRP), uci/wgswitch stand-ins
tools/protonvpn-trial.sh     save/undo/report for trying protonvpn safely (not packaged)
scripts/check-secrets.sh     secret guard
setup-repo.sh                creates/configures the GitHub repo (already run; re-runnable)
.github/workflows/ci.yml     checks + build (develop, pull requests)
.github/workflows/release.yml  build main, publish Release + apk feed
```

## Release

The owner runs **Actions > release > Run workflow** on main with a bump
(patch, minor or major). `scripts/version.sh` works out the next `vX.Y.Z`
from the last tag; `release.yml` builds main through `ci.yml` at that
version (checks, then the SDK build that signs the index with the
`APK_SIGN_KEY` secret) and, if it all passes, publishes:

- a GitHub Release `vX.Y.Z` with the `.apk` files;
- the signed apk feed on Pages.

Versions live in the git tags, not the Makefiles: main is protected, so a
release can't commit a bump. `PKG_VERSION` stays `0.0.0` and `PKG_RELEASE`
`1`; don't bump them. Every other build is a test build,
`<last release>_git<commit time>`, which apk sorts between that release and
the next, so test builds install over each other in order.
