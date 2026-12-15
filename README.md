# openwrt-protonvpn

Proton VPN for OpenWrt routers, as an add-on to
[wgswitch](https://github.com/mateusrdp/openwrt-wgswitch). It signs in to
your Proton account, keeps one WireGuard certificate with the options you
pick, and shows Proton's whole server list in LuCI. wgswitch does the
tunnel work: connecting, handshake speed tests, health checks, the kill
switch and the connect/disconnect hook.

> **Status: in development.** This repository holds the API research
> (`doc/PROTON_API.md`), the test tools (`probe/`) and the release pipeline.
> The packages are being built on the `develop` branch. The apk feed below
> goes live with the first release; until then `apk update` will fail on it.

Unofficial. Not affiliated with or endorsed by Proton AG. It uses Proton's
private API the way their open-source Linux client does, so a Proton update
can break it until this project catches up (see "When Proton changes
something").

## What it does (once released)

- **Server list:**
  - grouped by country (collapsible) and sorted by city;
  - one row per physical Proton machine, listing the server names it
    carries;
  - Proton's load and score, plus wgswitch's real handshake time;
  - Secure Core (with its entry country) and IPv6 marked.
- **The same options as Proton's WireGuard download page:**
  - NetShield: off, malware, or malware + ads + trackers;
  - Moderate NAT;
  - NAT-PMP (port forwarding);
  - VPN Accelerator.
- **Free and paid plans.** Free accounts see free servers only, and get only
  VPN Accelerator, as on Proton's own page.
- **No config downloads.** The router builds each server's WireGuard
  configuration from the server list itself, with one key and one
  certificate for all servers. It shows up in your Proton dashboard as one
  WireGuard configuration.

## Requirements

- OpenWrt 25.12 or newer (apk package manager).
- [wgswitch](https://github.com/mateusrdp/openwrt-wgswitch), installed
  automatically from its feed.
- About 25 MB of space: Python 3 is needed for Proton's login (bcrypt,
  2048-bit SRP, Ed25519). Pulled in automatically: `python3-light`,
  `python3-bcrypt`, `python3-cryptography`, `gpgv2`.

## Install

Add both signed feeds once: wgswitch's (skip it if you already use wgswitch)
and this one. Then install:

```sh
# wgswitch feed
wget -O /etc/apk/keys/wgswitch.pem https://mateusrdp.github.io/openwrt-wgswitch/wgswitch.pem
echo 'https://mateusrdp.github.io/openwrt-wgswitch/packages.adb' > /etc/apk/repositories.d/wgswitch.list

# openwrt-protonvpn feed
wget -O /etc/apk/keys/protonvpn.pem https://mateusrdp.github.io/openwrt-protonvpn/protonvpn.pem
echo 'https://mateusrdp.github.io/openwrt-protonvpn/packages.adb' > /etc/apk/repositories.d/protonvpn.list

apk update
apk add protonvpn luci-app-protonvpn
```

`apk upgrade` keeps both up to date from then on.

**Without the feed:** download the `.apk` files from
[Releases](https://github.com/mateusrdp/openwrt-protonvpn/releases) and run
`apk add --allow-untrusted ./protonvpn-*.apk ./luci-app-protonvpn-*.apk`.
wgswitch must be installed first in that case.

Then open **LuCI > Network > VPN > Proton VPN** and sign in.

## Your Proton password (as designed)

- The password field is write-only. The password is used to sign in, then
  discarded; it is never written to `/etc/config` or anywhere else.
- What the router keeps is Proton's session token, readable by root only.
  Proton renews it every time it's used, and it lasts 30 days unused.
- You only type the password again if Proton ends the session.
- **2FA:** app codes (TOTP) work. Security-key-only accounts can't sign in
  from a router.
- **CAPTCHA:** if Proton asks for one, LuCI shows the link. Complete it on
  any device, then press continue.

## When Proton changes something

This depends on a private API, so expect occasional breakage.
`doc/PROTON_API.md` records every fact the code relies on and how it was
checked. `.claude/skills/proton-api-check/` is a step-by-step procedure for
finding what changed and fixing it, usable by Claude Code and OpenCode. The
live checks are run by the account owner with the scripts in `probe/`; no
credentials ever leave their machine.

## Development

- See `CLAUDE.md` for the rules and checks.
- Work happens on `develop`; CI (`ci.yml`) runs on every push.
- **Releasing:** bump `PKG_VERSION` in both Makefiles on develop, then merge
  develop into `main`. `release.yml` builds main, signs the packages with the
  `APK_SIGN_KEY` repository secret, and publishes a GitHub Release and the apk
  feed. Merging without a version bump publishes nothing.
- `setup-repo.sh` created this repository's settings; it is safe to re-run.

## License

GPL-3.0-or-later. The login code is a port of Proton's GPL-3.0
python-proton-core.
