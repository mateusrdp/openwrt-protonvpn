# Proton VPN API: what openwrt-protonvpn relies on

Everything known about Proton VPN's (undocumented) API and server behaviour
that this project depends on, how each fact was established, and what is
still open. **This file is the contract**: when Proton changes something,
the `proton-api-check` skill (`.claude/skills/proton-api-check/`) works
through it section by section.

Each fact is marked:

- **[verified]**: observed against the live API with a real (paid) account,
  using the scripts in `probe/`
- **[source]**: read in Proton's open-source clients, not exercised live
- **[measured]**: a timing or behaviour measured with real tunnels; it may
  vary over time and between servers

Last verified: 2026-12-15, Proton Unlimited account, from Australia.
Free accounts were not tested; they are assumed to behave the same, with
fewer servers and options (see "Free vs paid").

---

## 1. Baseline

Facts were checked against these upstream commits. The skill diffs from
here.

| Repository | Commit | Date | Version |
|---|---|---|---|
| github.com/ProtonVPN/python-proton-core | `9bd4662ddde2d439e4e8c900f0431e23958bd512` | 2026-04-27 | 0.7.4 |
| github.com/ProtonVPN/python-proton-vpn-api-core | `15190265d80c52ba67009f45d96dadaf7f1d104a` | 2026-12-07 | 7.0.0 |
| github.com/ProtonVPN/proton-vpn-gtk-app | `cddc5d9af3a1a87d339175ca08bd1f9c2ea751f1` | 2026-12-07 | 4.22.0 |
| github.com/ProtonVPN/python-proton-vpn-local-agent | `74ec6f4f093805d766f11f9ef522bf1120591058` | 2026-05-26 | |
| github.com/hatemosphere/protonvpn-wg-confgen (prior art) | `ea1458cd4733115c27a9c83e734e6f7d92c75d2b` | 2026-12-11 | |

`doc/proton-api-shapes.json` holds the structure of every response seen in
the last full run, for comparison with a new `probe/run-all.py` report.

---

## 2. Client identity

| Item | Value | Status |
|---|---|---|
| API host | `https://vpn-api.proton.me` | [verified] |
| `x-pm-appversion` | `linux-vpn-gui@<api-core version>+<arch>`, e.g. `linux-vpn-gui@7.0.0+x86-64`; on the router `+aarch64` | [verified] |
| `User-Agent` | `ProtonVPN/<api-core version> (Linux; <distro>/<version>)` | [verified] |
| `Accept` | `application/vnd.protonmail.v1+json` | [verified] |

- The version is **python-proton-vpn-api-core's**, from the first line of
  its `versions.yml`. It is not the GTK app's version.
  `session_holder.py` builds both headers. [source]
- Outdated versions get **code 5003** ("App version no longer supported").
  `linux-vpn@4.13.1` was refused and 4.19.0 accepted in an earlier
  third-party report. Expect to bump this regularly. [source]
- A web app version (`web-vpn-settings@…`) reportedly triggers CAPTCHAs
  more often. Use the Linux client's. [source: prior art]
- Presenting as Proton's Linux client is required for VPN sessions. This is
  the main reason the project can break without warning.

---

## 3. Authentication

### Login flow [verified]

1. `POST /auth/info` with `{"Username"}`. The response carries `Modulus`,
   `ServerEphemeral`, `Salt`, `SRPSession`, `Version` (4 observed) and
   `ClaimedAddresses`.
2. **Verify the modulus.** It is a PGP cleartext-signed message. The
   signature must verify against Proton's modulus key, fingerprint
   `248097092b458509c508dac0350585c4e9518f26` (the key itself is in
   `probe/proton-probe.py` and `python-proton-core/proton/session/api.py`).
   This guards against a substituted weak modulus.
   - `gpgv` with a de-armored keyring works.
   - On OpenWrt this needs the `gpgv2` package.
   - Take the signed text (one base64 line, 256 bytes little-endian) from
     the cleartext message itself. OpenWrt 25.12's `gpgv` verifies but
     writes nothing for `--output -` (router, 2026-12-15); Debian's 2.4.4
     does print it.
3. **SRP-6a with Proton's variant.** Everything is 2048-bit and
   little-endian, and all hashes are `PMHash`: four SHA-512s of
   `data‖0..3`, concatenated (256 bytes).
   - `k = PMHash(g‖N)` with `g = 2`
   - `u = PMHash(A‖B)`
   - `x = PMHash(bcrypt($2y$10$, password[:72], salt) ‖ N)`. The bcrypt
     salt is `bcrypt_b64((salt‖"proton")[:16])[:22]`.
   - `M = PMHash(A‖B‖K)`, and the expected server proof is `PMHash(A‖M‖K)`.
   - Only auth versions 3 and 4 exist. Older accounts must log in once on
     the web.
   - `probe/selftest.py` checks this implementation against all of
     python-proton-core's test vectors: 11 verifiers, 11 full exchanges,
     valid and tampered moduli.
4. `POST /auth` with `Username`, `ClientEphemeral`, `ClientProof` and
   `SRPSession`. The response has `ServerProof`, which must match;
   `UID`, `AccessToken`, `RefreshToken`, `Scopes`, `2FA`, `PasswordMode`
   (1 = single password); and `ExpiresIn` (1800 s).
5. **2FA** is needed when `Scopes` contains `twofactor` (the scope string
   was `self parent user twofactor`). Send `POST /auth/2fa` with
   `{"TwoFactorCode": "123456"}`. The scopes then become
   `self parent user loggedin vpn verified settings`.
   - `2FA.Enabled` is a bitmask: 1 = TOTP, 2 = FIDO2. 3 was observed (both).
     TOTP works on such an account.
   - FIDO2-only accounts can't log in from a router.
   - 2FA is always a separate call, never part of `/auth`. [source]
   - `8002` means a wrong password. [source]

### Session lifetime [verified]

- The access token from `/auth` lasts **30 minutes** (`ExpiresIn` 1800).
- `POST /auth/refresh` takes
  `{"ResponseType": "token", "GrantType": "refresh_token", "RefreshToken": …, "RedirectURI": "http://protonmail.ch"}`.
  It returns a new access token **and a new refresh token**, with
  `ExpiresIn` **2592000 (30 days)** and `RefreshCounter`.
- So the router needs the password only for the first login, or after the
  session dies. Store the newest refresh token every time.
- `DELETE /auth` logs the session out.

### Human verification (CAPTCHA) [source]

- Code **9001** (HTTP 422). `Details.WebUrl` is an https page and
  `Details.HumanVerificationToken` is the token. `methods=` in the URL lists
  `captcha`, `ownership-email` and/or `ownership-sms`.
- The user completes the page in a browser. The client then **retries the
  same request with the same token** in the headers
  `x-pm-human-verification-token` and `x-pm-human-verification-token-type`
  (`captcha`, or the comma-joined `ownership-*` methods).
- 12087 means the token was rejected.
- It never triggered in 7 live logins, from a residential IP and from
  behind Proton itself. The router flow: LuCI shows the link, the user
  completes it on any device, then presses continue.

---

## 4. Account

- `GET /vpn/v2` returns `VPN.PlanName` (`bundle2022`), `PlanTitle`
  (`Proton Unlimited`), `MaxTier` (2 = paid, 0 = free), `MaxConnect` (11),
  `Status`, `Groups` (`vpn-paid`) and `NetShield` capabilities
  (`Malware`, `AdsAndTrackers`, `AdultContent`). [verified]
- `VPN.Name` and `VPN.Password` are OpenVPN/IKEv2 credentials: secret, and
  never logged.
- `GET /vpn/v1/location` returns `IP`, `Country`, `ISP`, `Lat` and `Long`.
  Only `Country` is ever shown. The `/24` of the IP is sent as `x-pm-netzone`
  with server-list requests, as the official client does. [verified]

---

## 5. Server list

### Which endpoint [verified]

- `GET /vpn/v1/logicals?SecureCoreFilter=all&WithState=true` returns
  everything, **including `Status`, `Load` and `Score`**. Use this.
- `GET /vpn/v2/logicals?...` drops `Status`, `Load`, `Score` and `Domain`
  and adds `StatusID`, `StatusReference` and `EntryIPv6`.
  - Loads then come from `GET /vpn/v2/status/<StatusID>/binary` (163 kB).
  - That file needs Proton's decoder (proton-vpn-binary-status) and a port
    of its scoring.
  - Fall back to v2 only if v1 is ever withdrawn.
- No `If-Modified-Since` caching has been tried yet. The full v1 list takes
  about 6 to 8 s to fetch.

### Size and shape (2026-12-15) [verified]

- 18,836 logical servers in 149 countries. Tier 0 (free): 123. Tier 2
  (paid): 18,713.
- Feature bits (`Features`):

  | Bit | Feature | Servers |
  |---|---|---|
  | 1 | Secure Core | 565 |
  | 2 | Tor | 7 |
  | 4 | P2P | 15,636 |
  | 8 | Streaming | 17,691 |
  | 16 | IPv6 | 11,970 |

- Logical fields: `Name`, `EntryCountry`, `ExitCountry`, `City`,
  `State` (on 6,015), `Tier`, `Features`, `Status`, `Load`, `Score`,
  `Location{Lat,Long}`, `Domain`, `ID`, `HostCountry`, `Region`,
  `OrganizationID`, `VPNGatewayID`, and `Servers[]`.
- Physical fields (`Servers[]`): `EntryIP`, `ExitIP`, `X25519PublicKey`,
  `Label`, `Status`, `Domain`, `ID`, `Generation`, `ServicesDown` and
  `ServicesDownReason`.

### Physical machines vs logical servers [verified]

- 19,728 physical entries sit on only **1,468 machines**, counting a
  machine as a distinct (`EntryIP`, `X25519PublicKey`) pair.
- 1,330 machines carry several logical servers, **up to 100 each**.
  For example, `AU#200`–`AU#212` are one machine.
- 18,847 entries carry a `Label` (`"0"`, `"1"`, … up to at least `"21"`).
  Every one of them lists `ExitIP == EntryIP`, so no machine lists more
  than one exit IP. Unlabelled entries are all Secure Core.
- **Keys are not unique per machine.** A Secure Core entry reuses its exit
  machine's key: `IS-AU#1`, entering in Iceland, has the same
  `X25519PublicKey` as `AU#327`–`AU#338`. So identify a server by
  **key and endpoint**, never by key alone.
- At the WireGuard level, all logical servers on one machine are **the same
  peer**: same endpoint, same key.
- Measured: different servers on one machine gave the same exit IP. See
  section 8.
- **`Load` and `Score` are per logical server, and differ within a
  machine** (owner's router, 2026-12-16, 1,453 machines with several
  names):
  - Load spread (highest minus lowest name): 0 points on 144 machines,
    1-2 on 66, 3-5 on 124, 6-10 on 958, 11-20 on 105, over 20 on 56.
    Median 9, 90th percentile 12, largest 78.
  - The widest are Secure Core pairs (`IS-AU#1`, `CH-LT#1`, `SE-FI#1`),
    e.g. 15% and 82% on one machine.
  - Score differs on 1,313 machines, typically in the third decimal
    (2.9905 to 2.9916 across `US-DC#100`'s 100 names).
  - `Status` differs on 4 machines.
  - Likely, but not verified: each name's figures belong to its own exit
    IP (`Label`), and the machine picks the exit per key (section 8), so
    the router can't tell which name's figures apply to its tunnel.
  - So the list shows the **average** (and sorts by it), with the
    **range** when names differ: load by any amount, score by more than
    0.01. A machine is online if any of its names is.

### Free vs paid [source + verified]

- Free accounts see Tier 0 servers (`*-FREE#n`). The only option they get on
  the dashboard is VPN Accelerator. Port forwarding, Moderate NAT and Secure
  Core are paid. Proton's support pages say so; it is not tested here.
- A paid account sees all 18,836 servers, including the free ones.

---

## 6. Keys and certificates

### Key material [verified]

- The client generates an **Ed25519** key and registers its public key as
  SubjectPublicKeyInfo PEM.
- WireGuard uses the **X25519 key derived from the same seed**: clamp the
  first 32 bytes of `SHA-512(seed)`. That is libsodium's
  `crypto_sign_ed25519_sk_to_curve25519`; `probe/selftest.py` checks it
  against libsodium.
- `ClientKeyFingerprint` in the response is
  `base64(SHA-512(X25519 public key))`. It matched on every issue, which
  proves the derivation.
- On OpenWrt, Ed25519 is available through `python3-cryptography`.

### `POST /vpn/v1/certificate` [verified]

```json
{
  "ClientPublicKey": "-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----\n",
  "Mode": "persistent",
  "DeviceName": "openwrt-protonvpn",
  "Duration": "525600 min",
  "Features": {"NetShieldLevel": 0, "RandomNAT": true, "PortForwarding": false, "SplitTCP": true},
  "Renew": true
}
```

- **`Mode: "persistent"`** creates a dashboard configuration. With no
  `Mode`, the certificate is a session certificate: what Proton's apps use,
  lasting up to 7 days.
  - Persistent certificates are granted the requested `Duration`, up to
    365 days. 24 h was used in tests.
  - Session certificates are clamped to 7 days, minimum 10 min. [source:
    prior art]
- **`Renew: true` with the same key** re-issues the certificate in place:
  new serial, still one dashboard entry, with the new `Features` echoed back.
  **But the servers keep applying the features the key was first registered
  with** (section 8, NetShield). Renewal is only good for extending the
  lifetime. A settings change needs a new key.
- The response has `Certificate`, `ClientKey`, `ClientKeyFingerprint`,
  `SerialNumber`, `ExpirationTime`, `RefreshTime` (75 % of the lifetime),
  `Mode`, `DeviceName`, `Features`, `ServerPublicKey` and
  `ServerPublicKeyMode` (`EC`).

### Feature keys [verified]

| Dashboard option | Key | Values |
|---|---|---|
| NetShield | `NetShieldLevel` | 0 off, 1 malware, 2 malware + ads + trackers |
| Moderate NAT | `RandomNAT` | **inverted**: `false` = Moderate NAT on; `true` (default) = strict |
| NAT-PMP (port forwarding) | `PortForwarding` | bool |
| VPN Accelerator | `SplitTCP` | bool, default `true` |
| (per-server exit) | `Bouncing` | the physical server's `Label`, as a **string** |

- **The API accepts Moderate NAT and NAT-PMP together**, though the
  dashboard forbids the pair. The router's UI must enforce it.
- `Bouncing` is accepted and echoed back, but has had no observable effect.
  See section 8.
- `GET /vpn/v1/certificate/all?Mode=persistent&Limit=100` lists the
  account's configurations (23 on the test account). `Total` and
  `Features` come back as they were sent.
- `DELETE /vpn/v1/certificate` with `{"ClientPublicKey": …}` (or
  `SerialNumber`) revokes, returning `Count`. `Count` is 0 when nothing
  matched, so check it.

### Rate limit [verified]

- **HTTP 429, code 2028, "Too many certificates generated. Please try again
  later"**, after 5 issues or renewals within about 7 s. It passed again
  about a minute later.
- Requests paced 13 s apart never hit it, over 9 in a row.
- The router therefore issues certificates **only** when settings change,
  and renews only when `RefreshTime` passes. Never on connect or failover.

---

## 7. WireGuard configuration [verified]

Three dashboard exports (free `SG-FREE#13`, paid `AU#203`, Secure Core
`IS-AU#1`) are this template, with nothing else:

```ini
[Interface]
# <comment lines echoing the chosen options>
PrivateKey = <X25519 private key derived from the Ed25519 seed>
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
# <logical server name>
PublicKey = <Servers[].X25519PublicKey>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = <Servers[].EntryIP>:51820

PersistentKeepalive = 25
```

- Each export's peer key and endpoint matched exactly one physical entry in
  the API, checked with `run-all.py check-conf`. So the router builds these
  itself and never downloads them.
- `# Bouncing = N` in an export is the certificate's `Bouncing` feature.
  The other `#` lines echo the chosen options.
- `AllowedIPs` includes `::/0` with no IPv6 `Address`. IPv6 is black-holed
  in the tunnel, so it can't leak. wgswitch's split routes (`::/1`,
  `8000::/1`) handle this.
- IPv6 inside the tunnel (`2a07:b944::2:2/128`, DNS `2a07:b944::2:1`) is
  documented by prior art and **not tested**.
- 10.2.0.1 is also Proton's DNS resolver, where NetShield filters, and the
  local agent's address (section 9).

---

## 8. Server behaviour, measured with real tunnels [measured]

Tests ran from a Linux PC, in a network namespace whose only route was the
test tunnel. The PC itself was behind the home network's own Proton tunnel,
so every test was WireGuard inside WireGuard. That nesting is the likely
reason for two effects that won't apply on the router:

- **Your own exit machine refuses you.** The two servers on the Proton
  machine the PC already exited through never completed a handshake.
- **Packet size.** The test tunnel used MTU 1280 to fit inside the outer
  tunnel. A working tunnel also ran at 1420, so MTU was not the cause of
  any failure.

### A new key needs up to 10 s

The tunnel handshakes at once but passes no traffic until then. TLS fails
with `UNEXPECTED_EOF`.

| Time after creating the certificate | Handshake | Traffic |
|---|---|---|
| 1 s | yes | **no** |
| 10, 20, 40, 60, 90, 120, 180 s | yes | yes |

- This explains every "handshake but no traffic" result in earlier runs:
  those tunnels were opened within seconds of a certificate change.
- It matches the note in openwrt-setup's PROJECT_CONTEXT that Proton servers
  "handshake but route nothing", which is why `wgswitch connect` checks
  traffic, not just the handshake.
- The router waits 30 s after creating a key before it trusts a connect
  check. NetShield DNS took that long (see "Feature changes need a new key").

### Every option passes traffic on its own

Moderate NAT, Accelerator off, NetShield 2, NAT-PMP, and Moderate NAT plus
Bouncing each passed traffic on the same server, once the key had settled.

### The exit IP is fixed per key, per machine

- `AU#373` (label 10) and `AU#375` (label 12) are one machine, listed with
  ExitIP 79.127.155.65. Every session with one key exited from
  79.127.155.74, over about 15 minutes and 30 sessions:
  - to either server;
  - with no `Bouncing`, `Bouncing: "10"` or `Bouncing: "12"`.
- A different key on the same machine exited from .83, in an earlier run.
  An exit seen once at .74 then .83 within one run happened shortly after
  certificate changes.
- **Conclusion:** `Bouncing` in a persistent certificate has no observable
  effect, and the router can't choose between logical servers on one
  machine. An earlier conclusion that Bouncing selects the exit IP was
  wrong: it compared two different keys.

### Revocation is slow

After `DELETE /vpn/v1/certificate` returned `Count: 1`, **new** sessions
with the revoked key still passed traffic at 0, 30, 60, 120, 180, 240 and
300 s. Servers evidently cache a key's authorisation for a long time.
Revoking a key is not an immediate security measure.

### Feature changes need a new key

Measured with `probe/run-netshield.py` on `AU#294`. NetShield 2 makes
Proton's DNS (10.2.0.1) answer NXDOMAIN for ad domains, so this setting can
be observed from outside. The test domain was `doubleclick.net`, with
`proton.me` as the control.

| Key and certificate | t+15 s | t+30 s to t+480 s |
|---|---|---|
| key 1, created with NetShield 0 | ad query timed out; control resolved | (not tested) |
| key 1, **renewed** with NetShield 2 | resolved normally | resolved normally at 30, 60, 120, 240, 360 and 480 s |
| key 2, **created** with NetShield 2 | ad query timed out; control resolved | **NXDOMAIN (blocked)** at 30 s |

- The servers apply a key's features from when **it was first registered**.
  Renewing with different features changed nothing in 8 minutes, even though
  the API echoed the new features back.
- For new keys, DNS for some names times out for the first ~15–30 s, while
  others resolve. Allow **30 s** after creating a key before trusting
  NetShield or a connect check.
- The two keys exited from different IPs on the same machine (.180 and .183),
  which supports "the exit IP is fixed per key".

So a settings change means: generate a new key, create a persistent
certificate for it, let it settle 30 s, reconnect with it, then revoke the
old key. That is one certificate per change, well within the rate limit.
The old key may keep working for a while after revocation, which is
harmless here.

---

## 9. The local agent (not used yet) [source]

Proton's apps don't put features in certificates per connection. After
connecting, they open **TLS to `10.2.0.1:65432` inside the tunnel**,
authenticated with the session certificate and key. They pin Proton's root
and intermediate CAs, which are in python-proton-vpn-local-agent
`local_agent_rs/src/agent_connector.rs`. Then they exchange JSON messages:

- `features-set` with kebab-case keys: `netshield-level`, `split-tcp`,
  `randomized-nat`, `port-forwarding`, `bouncing`, `jail`, `safe-mode`;
- status replies (`connected`, client and server IPs, NetShield statistics).

Reason codes include 86250–86252: "Conflict between remote bouncing and
non-randomized NAT / no split tcp / port forwarding".

This is how Proton's apps apply features and Bouncing live. A new key per
settings change does the same job for the router, using only the REST API
already needed, so the agent is left out. Revisit it only if Bouncing turns
out to matter, or if per-change keys stop working.

---

## 10. Error codes seen or handled

| Code | HTTP | Meaning | Handling |
|---|---|---|---|
| 1000 / 1001 | 200 | success | |
| 2028 | 429 | too many certificates | back off at least 60 s; pace issues at least 13 s apart |
| 5003 | | app version too old | bump the client version (proton-api-check skill) |
| 5099 | | app version not supported for external accounts | as 5003 |
| 8002 | 422 | wrong password | ask again |
| 9001 | 422 | human verification needed | show `Details.WebUrl`, retry with the token |
| 9002 | | device verification | not handled; report |
| 9100 | | 2FA required for this call | complete `/auth/2fa` |
| 10013 | | legacy two-password mode | the user must switch on the web |
| 12087 | | human verification token invalid | restart verification |
| 401 | 401 | access token expired | `/auth/refresh` once, then re-login |

---

## 11. What this means for openwrt-protonvpn

| Decision | Because |
|---|---|
| Python helper on the router: `python3-light`, `python3-bcrypt`, `python3-cryptography`, `gpgv2` | bcrypt, 2048-bit SRP, Ed25519 and PGP verification don't fit in shell |
| One key and one persistent certificate for all servers. A **new key** on every settings change (create, settle 30 s, reconnect, revoke the old one); `Renew` only to extend the lifetime | one key works everywhere; servers only honour a key's original features; rate limit |
| Configs generated from the server list and never downloaded | exports are a fixed template |
| The LuCI list is **physical machines**, grouped by exit country and sorted by city. Each row shows its logical names, Proton's load and score (average, plus the range when its names differ), wgswitch's handshake time, Secure Core with its entry country, and IPv6 | logical servers on one machine are the same peer; 18,836 rows become about 1,468, so handshake tests are feasible |
| No Bouncing | no observable effect |
| At least 30 s settle time after creating a key, before a connect check | traffic after up to 10 s, NetShield DNS after up to 30 s |
| Password write-only, used to log in and then discarded; only the refresh token (renewed on use) is kept, root-only | 30-day refreshable sessions |
| Moderate NAT and NAT-PMP made mutually exclusive in the UI | the API doesn't enforce it |
| v1 server list; refresh every few hours | v1 has load and score; the list is large |

---

## 12. Reproducing

```sh
cd probe
python3 -I selftest.py <path to a python-proton-core checkout>   # offline
./run-all.py free.conf paid.conf secure.conf  # full API and tunnel run, ~3 min
./run-timing.py                               # propagation and revocation timings, ~15 min
./run-netshield.py                            # does a feature change apply, ~10 min
```

- Needs `python3-bcrypt`, `python3-cryptography` and `gpgv`, plus
  `wireguard-tools` and `sudo` for tunnels.
- Run them as a normal user. They use `sudo` only for the network
  namespace.
- On Debian, AppArmor lets `wg` read keys only from `/etc/wireguard`. The
  scripts find this out by themselves.
- Every report is sanitised: no username, IPs, tokens, keys or serials.
  Check it anyway before sharing.
