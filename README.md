# openwrt-protonvpn

Proton VPN for OpenWrt routers, as an add-on to
[wgswitch](https://github.com/mateusrdp/openwrt-wgswitch). It signs in to
your Proton account, keeps one WireGuard certificate with the options you
pick, and shows Proton's whole server list in LuCI. wgswitch does the
tunnel work: connecting, handshake speed tests, health checks, the kill
switch and the connect/disconnect hook.

> **Status: 0.1.0, first version, not yet tested on a router.** The
> Proton side is tested against the live API (`probe/`) and offline in CI
> (`tests/run.py`). Needs wgswitch 0.2.0 or newer (profile providers). The
> apk feed below goes live with the first release.

Unofficial. Not affiliated with or endorsed by Proton AG. It uses Proton's
private API the way their open-source Linux client does, so a Proton update
can break it until this project catches up (see "When Proton changes
something").

## What it does

- **Server list:**
  - grouped by country (collapsible) and sorted by city;
  - one row per physical Proton machine, listing the server names it
    carries;
  - Proton's load and score (a range when the server names on one machine
    differ; sorted by the average), plus wgswitch's real handshake time;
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

Then open **LuCI > Network > Proton VPN** and sign in.

### Trying it on a router you rely on

`tools/protonvpn-trial.sh` gives you a way back. It is a standalone script,
not part of a package, so it works before protonvpn is installed and after
it is removed. Get it onto the router first:

```sh
wget -O protonvpn-trial.sh https://raw.githubusercontent.com/mateusrdp/openwrt-protonvpn/develop/tools/protonvpn-trial.sh

sh protonvpn-trial.sh install   # save, add the feeds if missing, upgrade wgswitch, install protonvpn
sh protonvpn-trial.sh undo      # off the Proton profile, protonvpn removed, wgswitch
                                #   back to the saved version and profile; needs no internet
sh protonvpn-trial.sh report    # diagnostics to share; keys, username and global IPv6 removed
```

`install` saves first (`save` does just that): wgswitch's version and
profile, its `.apk` files from its GitHub release, and a full config backup
(`sysupgrade -b`). It then installs any `.apk` files in the script's folder
(or the folder you name) and gets the rest from the feeds, so before a
release you can drop CI's `feed` artifact next to it. `install --offline`
downloads nothing: every package has to be in that folder (including the
installed wgswitch version, for `undo`) or already on the router.

`undo` disconnects first, so traffic goes out directly before anything else
changes, and writes a report before it starts. It keeps `/etc/protonvpn`
(sign-in and key), so trying again issues no new certificate;
`undo --purge` signs out and deletes it. The state lives in
`/mnt/data/protonvpn-trial` if `/mnt/data` exists, otherwise
`/root/protonvpn-trial` (`TRIAL_DIR` overrides). If `wgswitch` itself stops
answering, switch off whatever routes clients into the tunnel (what your
`hook` does on disconnect) to get them online again.

## Your Proton password

- The password field is write-only. The password is used to sign in, then
  discarded; it is never written to `/etc/config` or anywhere else.
- What the router keeps is Proton's session token, readable by root only.
  Proton renews it every time it's used, and it lasts 30 days unused.
- You only type the password again if Proton ends the session.
- **2FA:** app codes (TOTP) work. Security-key-only accounts can't sign in
  from a router.
- **CAPTCHA:** if Proton asks for one, LuCI shows the link. Complete it on
  any device, then press continue.

## Using it

1. **Sign in** on **Network › Proton VPN**. Give the 2FA code if asked; if
   Proton wants a CAPTCHA, the page shows the link.
2. The router then creates its WireGuard key and loads the server list. The
   key appears in your Proton dashboard as one WireGuard configuration,
   named "OpenWrt <hostname>" (option `device_name`).
3. **Pick options** (NetShield, Moderate NAT, NAT-PMP, VPN Accelerator) and
   press **Apply options**. Proton's servers apply options per key, so each
   change creates a new key, waits about 30 s for it to reach Proton's
   servers, reconnects, and revokes the old key.
4. **Choose your countries** in **Countries** (saved, option `country`;
   none = all). Only those countries' servers, plus your starred ones, are
   sent to the page; the router keeps the full list. Narrow it further with
   **Cities** (saved, option `city`). Within each country, servers are
   sorted by city, then Proton's Score (lower is better), then load.
5. **Connect** to any server. The server list shows physical machines:
   servers sharing one machine are the same WireGuard endpoint.
6. **Star** the servers you like. Starred servers are what wgswitch tests by
   default and what its kill switch fails over to. Status, health checks and
   the kill switch settings are on **Network › VPN**.

The CLI does the same from a shell:

```
protonvpn status                 account, certificate, options, server list
protonvpn servers                refresh the server list
protonvpn servers --cached       apply a new country selection without downloading
protonvpn apply                  make the certificate match /etc/config/protonvpn
protonvpn logout | reset         sign out | also revoke the key in your account
wgswitch connect protonvpn.CH-2  connect to a server by its id
```

Upkeep runs at boot and every 3 hours from cron (`protonvpn maintain`): it
refreshes the list, keeps the session alive and renews the certificate
before it expires.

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
- **Releasing:** merge develop into `main`, then run **Actions > release >
  Run workflow** on `main` and pick the bump (patch, minor or major from the
  last `vX.Y.Z` tag). `release.yml` builds main at that version, signs the
  packages with the `APK_SIGN_KEY` repository secret, and publishes a GitHub
  Release and the apk feed. Merging alone only builds and checks. Versions
  live in the tags (`main` is protected, so a release can't commit a bump);
  other builds are test builds, `<last release>_git<commit time>`.
- `setup-repo.sh` created this repository's settings; it is safe to re-run.

## License

GPL-3.0-or-later. The login code is a port of Proton's GPL-3.0
python-proton-core.
