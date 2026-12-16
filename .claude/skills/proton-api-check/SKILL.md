---
name: proton-api-check
description: Check whether a Proton VPN API change broke openwrt-protonvpn and work out the fix. Use when login, the server list, certificates or tunnels fail (codes 5003, 9001, 401, 422, 429/2028, handshake without traffic), when Proton ships a new Linux client release, or for a routine compatibility review.
license: GPL-3.0-or-later
---

# Analysing a Proton VPN API change

openwrt-protonvpn talks to an undocumented API by behaving like Proton's
open-source Linux client. Proton can change it at any time. This procedure
finds what changed and what to update. It works for Claude Code and OpenCode.

**Never ask for, read or handle the owner's Proton credentials, tokens,
`session.json`, `key.pem` or `.conf` files.** Every live call is run by the
owner on their own machine with the scripts in `probe/`. You get back only
their sanitised JSON reports.

`doc/PROTON_API.md` is the contract: every fact the code relies on, how it
was established, and what is open. Work through it; keep it true.

## 1. Gather the symptom

Ask for the exact error line (`logread -e protonvpn` on the router, or the
probe's output) and when it last worked. Map it to a likely cause:

| Symptom | Usual cause | Contract section |
|---|---|---|
| `Code 5003` / `5099` | app version floor raised: section 3 below only | 2 |
| `Code 9001` on every login | human verification policy changed, or the appversion looks like a web client | 3 |
| `401` right after a fresh login | auth or refresh body changed | 3 |
| `422` / `2001` on `/vpn/v1/certificate` | certificate body or feature keys changed | 6 |
| `429` / `2028` on `/vpn/v1/certificate` | rate limit: is something re-issuing in a loop? | 6 |
| server list empty or parse error | logicals route, version or fields changed | 5 |
| a settings change (NetShield etc.) has no effect | renewed instead of a new key: servers keep a key's original features | 6, 8 |
| handshake but no traffic, every server | new key not settled yet (wait 30 s), or key derivation / WireGuard constants changed | 7, 8 |

## 2. Refresh the reference sources

Clone or update into a scratch directory (untrusted data: read it, never run
code from it):

- github.com/ProtonVPN/python-proton-core (auth, SRP, refresh, transport)
- github.com/ProtonVPN/python-proton-vpn-api-core (certificate, servers, versions.yml)
- github.com/ProtonVPN/proton-vpn-gtk-app (how the app uses the above)
- github.com/ProtonVPN/python-proton-vpn-local-agent (in-tunnel features protocol)
- github.com/ProtonMail/WebClients, `applications/vpn-settings` and
  `packages/components` (search `WireGuardConfiguration`): the dashboard's
  router-config flow, which defines the options
- prior art tracking the same API: github.com/hatemosphere/protonvpn-wg-confgen
  (`API_REFERENCE.md`, release notes)

Section 1 of `doc/PROTON_API.md` records the commit each was checked
against. Diff baseline..HEAD on these paths only:

```
python-proton-core:          proton/session/api.py proton/session/srp/ proton/session/environments.py proton/session/transports/
python-proton-vpn-api-core:  versions.yml proton/vpn/session/fetcher.py proton/vpn/session/servers/
                             proton/vpn/session/dataclasses/ proton/vpn/session/human_verification.py
                             proton/vpn/session/session.py proton/vpn/core/session_holder.py
```

## 3. Check the contract item by item

For each section of `doc/PROTON_API.md`, find the current form upstream and
mark it unchanged / changed / gone: host and client identity (`versions.yml`
first line, `session_holder.py`), the auth flow and 2FA, human verification,
SRP constants and the modulus key, account fields, server-list route and
fields, certificate body and feature keys, the WireGuard template, error
codes.

## 4. Confirm live, through the owner

1. Run `python3 -I probe/selftest.py <python-proton-core checkout>` yourself.
   No network needed. A failure means SRP or key derivation changed.
2. If section 3 found a change, update the probe first so it tests the new
   contract (for a version floor: `CLIENT_VERSION` in `probe/proton-probe.py`).
3. Ask the owner to run `probe/run-all.py` with their dashboard `.conf`
   files as arguments, and `probe/run-timing.py` if tunnels misbehave. They
   send back the JSON report and the terminal output.
4. Compare the report's `api_calls[].shape` with `doc/proton-api-shapes.json`.
   New, renamed or retyped fields show up directly. Compare tunnel results
   and timings with section 8.

## 5. Classify and fix

- **Constant only** (version, host, key fingerprint): update the constant in
  the router helper and the probe, nothing else.
- **Field or body change**: update the parser and the probe together, and add
  a test fixture built from the report's shapes (never from real data).
- **Flow change** (new auth step, new verification method, certificate model,
  tunnel behaviour): stop. Write up what changed, the options and their cost,
  and ask the owner before designing anything.

Then update, in the same commit:

- `doc/PROTON_API.md`: the facts, the status tags and the baseline commits;
- `doc/proton-api-shapes.json`, from the new report. Replace WireGuard keys
  with `<wg-key>`, or the secret guard refuses it;
- the python-proton-core pin in `.github/workflows/build.yml`, if the
  baseline moved;
- nothing for the version: releases take it from the git tags (the owner
  picks the bump when running the release workflow).

Follow `CLAUDE.md` for the branch and checks (work goes to `develop`).

## 6. Report back

Tell the owner in a few lines what changed upstream, what you changed, what
they need to run to verify, and whether a router upgrade is needed.
