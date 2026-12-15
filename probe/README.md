# probe: testing the Proton VPN API from a PC

These scripts make the same API calls, and build the same tunnels, as the
router will. They established every `[verified]` and `[measured]` fact in
`doc/PROTON_API.md`, and they're how a Proton change gets diagnosed (see
the `proton-api-check` skill).

Your password is never stored. Session tokens and keys stay in
`~/.config/openwrt-protonvpn-probe/` (mode 0700). Every report is sanitised.

## Setup

```sh
# Debian/Ubuntu. Fedora: python3-bcrypt python3-cryptography gnupg2 wireguard-tools
sudo apt install python3-bcrypt python3-cryptography gpgv wireguard-tools
```

Run the scripts as your normal user. They ask for `sudo` only to build a
throwaway network namespace for test tunnels, so your own traffic and routes
are never touched.

## Scripts

| Script | What it does | Time |
|---|---|---|
| `run-all.py [dashboard.conf ...]` | login, refresh, account, both server lists; a certificate is created, each option is tried, then revoked; tunnels with and without Bouncing; checks your dashboard exports against the API | ~3 min |
| `run-timing.py` | how long a new certificate takes to pass traffic, whether exit IPs follow Bouncing, how long a revoked key keeps working | ~15 min |
| `run-netshield.py` | whether a NetShield change applies by renewing the same key, or needs a new key | ~10 min |
| `selftest.py <python-proton-core checkout>` | offline: SRP, modulus signature and key derivation against Proton's own test vectors | seconds |
| `proton-probe.py <command>` | single calls (`login`, `servers -v`, `cert-create`, `conf`, `check-conf` ...), mostly for debugging | |

Each `run-*` script prints its version first, then writes a
`protonvpn-*-<date>.json` report.

- **Check the report before sharing it:** search it for your username and
  your IP. Neither should appear.
- **Never share** `key.pem`, `session.json` or any `.conf` that holds a
  `PrivateKey`. The secret guard refuses them in this repo too.
- Dashboard `.conf` files passed to `run-all.py` are only read for their
  public peer lines (`PublicKey`, `Endpoint`). Redact the `PrivateKey` line
  first anyway.

## If Proton has moved on

`API error: ... Code 5003` means Proton raised its minimum app version. Find
the current one in the first line of
`https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/stable/versions.yml`
and retry with `PVPN_CLIENT_VERSION=<that version>`.

## Notes from running these

- On Debian, AppArmor only lets `wg` read keys from `/etc/wireguard`. The
  scripts find that out by themselves: the key file exists there for an
  instant, mode 0600, then it's deleted.
- If your PC already goes through a VPN, test tunnels run nested. They use
  MTU 1280, and skip the Proton machine you already exit from, which refuses
  you.
- Certificates are rate-limited (about 5 a minute). The scripts pace
  themselves.
