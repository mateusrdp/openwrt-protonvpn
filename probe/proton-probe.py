#!/usr/bin/env python3
"""proton-probe: exercise the Proton VPN API the way openwrt-protonvpn will.

Runs on a normal Linux PC. Every request mirrors what the router will send,
so a passing run here means the router design works. Nothing secret is ever
printed; `report` emits a sanitised summary that is safe to paste back.

Dependencies: python3 (3.9+), python3-bcrypt, python3-cryptography, gpgv.
These are also all packaged for OpenWrt (python3-bcrypt, python3-cryptography,
gpgv2), which is the point: this file is the prototype of the router helper.

State lives in ~/.config/openwrt-protonvpn-probe/ (mode 0700):
  session.json   UID + access/refresh tokens (never printed)
  key.pem        the Ed25519 key registered as a persistent certificate
  log.jsonl      sanitised record of every API call, for `report`
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

API = os.environ.get("PVPN_API", "https://vpn-api.proton.me")

# The API rejects unknown or outdated app versions with code 5003, and VPN
# sessions only come from VPN apps. These mirror Proton's Linux client
# (python-proton-vpn-api-core versions.yml + session_holder.py) and are the
# first thing to update when Proton raises its version floor.
CLIENT_VERSION = os.environ.get("PVPN_CLIENT_VERSION", "7.0.0")
ARCH = platform.machine().replace("_", "-")
APP_VERSION = os.environ.get("PVPN_APPVERSION", f"linux-vpn-gui@{CLIENT_VERSION}+{ARCH}")
USER_AGENT = os.environ.get("PVPN_USER_AGENT", f"ProtonVPN/{CLIENT_VERSION} (Linux; openwrt/25)")

STATE_DIR = os.path.expanduser(os.environ.get("PVPN_STATE", "~/.config/openwrt-protonvpn-probe"))
SESSION_FILE = os.path.join(STATE_DIR, "session.json")
KEY_FILE = os.path.join(STATE_DIR, "key.pem")
LOG_FILE = os.path.join(STATE_DIR, "log.jsonl")

# Proton signs every SRP modulus with this key (python-proton-core api.py).
# Verifying it stops a compromised TLS path from substituting a weak modulus.
SRP_MODULUS_KEY = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm
L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ
BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U
MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat
Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE
kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF
hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU
WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE
=Y4Mw
-----END PGP PUBLIC KEY BLOCK-----"""
SRP_MODULUS_FINGERPRINT = "248097092b458509c508dac0350585c4e9518f26"

# Logical server Features bitmap (python-proton-vpn-api-core servers/types.py)
FEATURE_BITS = {1: "secure_core", 2: "tor", 4: "p2p", 8: "streaming", 16: "ipv6"}

# Response fields whose values must never leave this machine
SECRET_KEYS = {
    "AccessToken", "RefreshToken", "UID", "Uid", "ServerProof", "SRPSession",
    "Modulus", "ServerEphemeral", "Salt", "Name", "Password", "Email",
    "ClientKey", "Certificate", "ClientKeyFingerprint", "SerialNumber",
    "HumanVerificationToken", "WebUrl", "IP", "Username", "DisplayName",
    "ClientPublicKey", "ClientPublicKeyFingerprint", "DeviceName", "GroupID",
    "ISP", "Lat", "Long", "UserID", "EventID", "FIDO2", "Credit", "Currency",
    "HasPaymentMethod", "Delinquent",
}


class ApiError(Exception):
    def __init__(self, status, body):
        self.status = status
        self.body = body if isinstance(body, dict) else {}
        self.code = self.body.get("Code")
        super().__init__(f"HTTP {status}, Code {self.code}: {self.body.get('Error', body)}")


# ---------------------------------------------------------------- utilities

def ensure_state_dir():
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)


def write_private(path, data):
    """Write a file readable by the owner only, created that way (no window)."""
    ensure_state_dir()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w" if isinstance(data, str) else "wb") as f:
        f.write(data)


def shape(value, depth=0):
    """Structure of a JSON value with secrets replaced by their type."""
    if isinstance(value, dict):
        return {k: (f"<{type(v).__name__}>" if k in SECRET_KEYS else shape(v, depth + 1))
                for k, v in value.items()}
    if isinstance(value, list):
        # One element is enough to show the structure; lists can be huge.
        return [shape(value[0], depth + 1), f"... {len(value)} items"] if value else []
    return value


def log_call(method, route, status, body):
    ensure_state_dir()
    entry = {"t": int(time.time()), "method": method, "route": route.split("?")[0],
             "status": status, "code": body.get("Code") if isinstance(body, dict) else None,
             "shape": shape(body) if isinstance(body, dict) else f"<{len(body)} bytes>"}
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")


# ---------------------------------------------------------------- HTTP

class Session:
    def __init__(self):
        self.uid = self.access = self.refresh_token = None
        self.scopes = []
        if os.path.exists(SESSION_FILE):
            with open(SESSION_FILE) as f:
                s = json.load(f)
            self.uid, self.access = s["UID"], s["AccessToken"]
            self.refresh_token, self.scopes = s["RefreshToken"], s.get("Scopes", [])

    def save(self):
        write_private(SESSION_FILE, json.dumps({
            "UID": self.uid, "AccessToken": self.access,
            "RefreshToken": self.refresh_token, "Scopes": self.scopes}))

    def clear(self):
        self.uid = self.access = self.refresh_token = None
        if os.path.exists(SESSION_FILE):
            os.remove(SESSION_FILE)

    def raw(self, method, route, body=None, headers=None, binary=False):
        h = {"x-pm-appversion": APP_VERSION, "User-Agent": USER_AGENT,
             "Accept": "application/vnd.protonmail.v1+json"}
        if self.uid:
            h["x-pm-uid"] = self.uid
            h["Authorization"] = f"Bearer {self.access}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        req = urllib.request.Request(API + route, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                payload = r.read()
                status = r.status
        except urllib.error.HTTPError as e:
            payload, status = e.read(), e.code
        if binary and status == 200:
            log_call(method, route, status, payload)
            return payload
        try:
            parsed = json.loads(payload or b"{}")
        except ValueError:
            parsed = {"Error": payload[:200].decode(errors="replace")}
        log_call(method, route, status, parsed)
        if status >= 400 or parsed.get("Code") not in (1000, 1001, None):
            raise ApiError(status, parsed)
        return parsed

    def call(self, method, route, body=None, headers=None, binary=False):
        """Authenticated call; refreshes the access token once on 401."""
        try:
            return self.raw(method, route, body, headers, binary)
        except ApiError as e:
            if e.status != 401 or not self.refresh_token:
                raise
            self.refresh()
            return self.raw(method, route, body, headers, binary)

    def refresh(self):
        r = self.raw("POST", "/auth/refresh", {
            "ResponseType": "token", "GrantType": "refresh_token",
            "RefreshToken": self.refresh_token, "RedirectURI": "http://protonmail.ch"})
        self.access, self.refresh_token = r["AccessToken"], r["RefreshToken"]
        self.scopes = r.get("Scopes", self.scopes)
        self.save()


# ---------------------------------------------------------------- SRP
# Port of python-proton-core srp/_pysrp.py + util.py + pmhash.py.
# All big integers are little-endian, 2048-bit (256 bytes).

SRP_LEN = 256


def pmhash(data):
    """Proton's 2048-bit 'expand hash': four SHA-512s with a counter byte."""
    return b"".join(hashlib.sha512(data + bytes([i])).digest() for i in range(4))


def to_int(b):
    return int.from_bytes(b, "little")


def to_bytes(n):
    return n.to_bytes(SRP_LEN, "little")


def bcrypt_b64(b):
    std = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    bcr = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return base64.b64encode(b).translate(bytes.maketrans(std, bcr))


def hash_password(password, salt, modulus_bytes, version):
    if version not in (3, 4):
        # Auth versions below 3 were retired in 2018; a web login upgrades them.
        raise SystemExit(f"Account auth version {version} unsupported: sign in once on the web.")
    bsalt = bcrypt_b64((salt + b"proton")[:16])[:22]
    # bcrypt silently ignores bytes past 72; truncating explicitly matches Proton.
    hashed = bcrypt.hashpw(password[:72], b"$2y$10$" + bsalt)
    return pmhash(hashed + modulus_bytes)


def srp_proofs(password, modulus_bytes, salt, server_ephemeral, version):
    """Returns (client_ephemeral, client_proof, expected_server_proof)."""
    N, g = to_int(modulus_bytes), 2
    k = to_int(pmhash(g.to_bytes(SRP_LEN, "little") + to_bytes(N)))
    a = secrets.randbits(256) | (1 << 255)
    A = pow(g, a, N)
    B = to_int(server_ephemeral)
    if B % N == 0:
        raise SystemExit("Invalid server ephemeral")
    u = to_int(pmhash(to_bytes(A) + to_bytes(B)))
    if u == 0:
        raise SystemExit("Invalid SRP scrambling parameter")
    x = to_int(hash_password(password, salt, to_bytes(N), version))
    v = pow(g, x, N)
    S = pow((B - k * v) % N, a + u * x, N)
    K = to_bytes(S)
    M = pmhash(to_bytes(A) + to_bytes(B) + K)
    server_proof = pmhash(to_bytes(A) + M + K)
    return to_bytes(A), M, server_proof


def verify_modulus(armored):
    """Check Proton's signature on the modulus with gpgv; return its bytes."""
    with tempfile.TemporaryDirectory() as tmp:
        # gpgv only reads binary keyrings, so de-armor the key ourselves
        # (base64 body between the blank line and the CRC line).
        body = SRP_MODULUS_KEY.split("\n\n", 1)[1].rsplit("\n=", 1)[0]
        keyring = os.path.join(tmp, "modulus.gpg")
        with open(keyring, "wb") as f:
            f.write(base64.b64decode(body))
        signed = os.path.join(tmp, "modulus.asc")
        with open(signed, "w") as f:
            f.write(armored)
        # Signed text goes to stdout, machine-readable status to stderr.
        p = subprocess.run(
            ["gpgv", "--homedir", tmp, "--keyring", keyring, "--status-fd", "2",
             "--output", "-", signed], capture_output=True, text=True)
    valid = [ln.split() for ln in p.stderr.splitlines() if ln.startswith("[GNUPG:] VALIDSIG ")]
    # VALIDSIG's last field is the primary key fingerprint (signing may be a subkey).
    if p.returncode != 0 or not valid or valid[0][-1].lower() != SRP_MODULUS_FINGERPRINT:
        raise SystemExit("SRP modulus signature did not verify - refusing to log in")
    return base64.b64decode(p.stdout.strip())


# ---------------------------------------------------------------- keys

def load_or_create_key():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    key = Ed25519PrivateKey.generate()
    write_private(KEY_FILE, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return key


def wg_keys(ed_key):
    """Proton registers the Ed25519 public key; WireGuard uses the X25519 key
    derived from the same seed (libsodium crypto_sign_ed25519_sk_to_curve25519)."""
    seed = ed_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    x_priv = X25519PrivateKey.from_private_bytes(bytes(h))
    x_pub = x_priv.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)
    return base64.b64encode(bytes(h)).decode(), base64.b64encode(x_pub).decode(), x_pub


def ed_public_pem(ed_key):
    return ed_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# ---------------------------------------------------------------- commands

def human_verification_headers(err):
    """Proton's browser verification: open WebUrl, complete it, then retry with
    the same token (python-proton-vpn-api-core human_verification.py)."""
    details = err.body.get("Details") or {}
    url, token = details.get("WebUrl"), details.get("HumanVerificationToken")
    if not url or not token:
        raise SystemExit(f"Human verification required but no URL given: {err}")
    methods = url.split("methods=", 1)[-1].split("&")[0].split(",") if "methods=" in url else []
    kind = "captcha" if "captcha" in methods else \
        ",".join(m for m in ("ownership-email", "ownership-sms") if m in methods)
    print("\nProton wants a human verification (code 9001). Open this in a browser,")
    print("complete it, then come back and press Enter:\n")
    print(f"  {url}\n")
    input("Press Enter once done... ")
    return {"x-pm-human-verification-token": token,
            "x-pm-human-verification-token-type": kind}


def cmd_login(args):
    s = Session()
    if s.uid:
        try:
            s.raw("DELETE", "/auth")
        except ApiError:
            pass
        s.clear()
    username = args.username or input("Proton username: ")
    password = getpass.getpass("Password (not echoed, never stored): ").encode()

    extra = {}
    for _ in range(2):  # one retry after a human verification
        try:
            info = s.raw("POST", "/auth/info", {"Username": username}, extra)
            modulus = verify_modulus(info["Modulus"])
            A, M, expected = srp_proofs(password, modulus, base64.b64decode(info["Salt"]),
                                        base64.b64decode(info["ServerEphemeral"]),
                                        info["Version"])
            auth = s.raw("POST", "/auth", {
                "Username": username,
                "ClientEphemeral": base64.b64encode(A).decode(),
                "ClientProof": base64.b64encode(M).decode(),
                "SRPSession": info["SRPSession"]}, extra)
            break
        except ApiError as e:
            if e.code in (9001, 12087) and not extra:
                extra = human_verification_headers(e)
                continue
            if e.code == 8002:
                raise SystemExit("Wrong username or password.")
            raise
    if base64.b64decode(auth["ServerProof"]) != expected:
        raise SystemExit("Server proof mismatch - not trusting this session.")

    s.uid, s.access, s.refresh_token = auth["UID"], auth["AccessToken"], auth["RefreshToken"]
    s.scopes = auth.get("Scopes", [])
    s.save()

    # A 'twofactor' scope means the session is unusable until 2FA completes
    # (python-proton-core needs_twofa). 2FA.Enabled: bit 1 TOTP, bit 2 FIDO2;
    # only TOTP can work on a router.
    if "twofactor" in s.scopes:
        if not (auth.get("2FA") or {}).get("Enabled", 1) & 1:
            raise SystemExit("Account uses only a security key for 2FA; TOTP is required.")
        code = input("2FA code: ").strip()
        r = s.raw("POST", "/auth/2fa", {"TwoFactorCode": code})
        s.scopes = r.get("Scopes", s.scopes)
        s.save()
    print(f"Logged in. Scopes: {', '.join(s.scopes)}")


def cmd_refresh(_):
    s = Session()
    if not s.refresh_token:
        raise SystemExit("Not logged in.")
    s.refresh()
    print("Refresh OK - new tokens saved.")


def cmd_account(_):
    s = Session()
    vpn = s.call("GET", "/vpn/v2")
    v = vpn.get("VPN", {})
    print(f"Plan: {v.get('PlanTitle') or v.get('PlanName')}  MaxTier: {v.get('MaxTier')}  "
          f"MaxConnect: {v.get('MaxConnect')}  Status: {v.get('Status')}")
    loc = s.call("GET", "/vpn/v1/location")
    print(f"Seen from country: {loc.get('Country')}")


def features_of(bitmap):
    return [name for bit, name in FEATURE_BITS.items() if bitmap & bit]


def fetch_logicals(s, version):
    route = f"/vpn/{version}/logicals?SecureCoreFilter=all&WithState=true"
    # The official client sends the caller's /24 so Proton can score servers.
    loc = s.call("GET", "/vpn/v1/location")
    netzone = ".".join(loc.get("IP", "0.0.0.0").split(".")[:3] + ["0"])
    return s.call("GET", route, headers={"x-pm-netzone": netzone})


def cmd_servers(args):
    s = Session()
    data = fetch_logicals(s, args.api)
    servers = data["LogicalServers"]
    if args.api == "v2" and data.get("StatusID"):
        blob = s.call("GET", f"/vpn/v2/status/{data['StatusID']}/binary", binary=True)
        print(f"v2 binary status file: {len(blob)} bytes (loads need Proton's decoder)")
    max_tier = s.call("GET", "/vpn/v2").get("VPN", {}).get("MaxTier", 0)

    by_country = {}
    for srv in servers:
        if args.country and srv.get("ExitCountry") != args.country.upper():
            continue
        by_country.setdefault(srv.get("ExitCountry"), []).append(srv)
    total_phys = sum(len(x.get("Servers", [])) for x in servers)
    print(f"{len(servers)} logical servers, {total_phys} physical, {len(by_country)} countries, "
          f"your MaxTier = {max_tier}")
    for cc in sorted(by_country):
        group = sorted(by_country[cc], key=lambda x: (x.get("City") or "", x.get("Name")))
        usable = [x for x in group if x.get("Tier", 9) <= max_tier]
        print(f"\n{cc}  ({len(usable)}/{len(group)} usable on your plan)")
        if not args.verbose:
            continue
        for srv in group:
            phys = srv.get("Servers", [])
            pk = all(p.get("X25519PublicKey") for p in phys)
            print(f"  {srv.get('City') or '-':18} {srv['Name']:14} tier={srv.get('Tier')} "
                  f"load={srv.get('Load', '?'):>3} status={srv.get('Status', '?')} "
                  f"{','.join(features_of(srv.get('Features', 0))) or '-':22} "
                  f"phys={len(phys)} wgkey={'yes' if pk else 'NO'}")
    if args.save:
        with open(args.save, "w") as f:
            json.dump(data, f)
        print(f"\nRaw list saved to {args.save} (public data, no account info).")


def requested_features(args):
    """Certificate Features, keys as Proton's clients send them. A missing key
    means the server default, so only send what the user chose."""
    f = {"NetShieldLevel": args.netshield,
         "RandomNAT": not args.moderate_nat,      # RandomNAT=false is Moderate NAT
         "PortForwarding": args.nat_pmp,
         "SplitTCP": not args.no_accelerator}     # SplitTCP is VPN Accelerator
    if args.moderate_nat and args.nat_pmp:
        raise SystemExit("Proton doesn't allow Moderate NAT and NAT-PMP together.")
    return f


def cmd_cert_create(args):
    s = Session()
    key = load_or_create_key()
    body = {"ClientPublicKey": ed_public_pem(key),
            "Mode": "persistent",
            "DeviceName": args.name,
            "Duration": f"{args.days * 24 * 60} min",
            "Features": requested_features(args)}
    if args.renew:
        body["Renew"] = True
    r = s.call("POST", "/vpn/v1/certificate", body)
    _, x_pub_b64, x_pub = wg_keys(key)
    expected_fp = base64.b64encode(hashlib.sha512(x_pub).digest()).decode()
    print(f"Certificate issued. Mode={r.get('Mode')} expires "
          f"{time.strftime('%Y-%m-%d', time.gmtime(r.get('ExpirationTime', 0)))}")
    print(f"Fingerprint matches derived WireGuard key: {r.get('ClientKeyFingerprint') == expected_fp}")
    print(f"Response fields: {', '.join(sorted(r))}")


def cmd_certs(_):
    s = Session()
    r = s.call("GET", "/vpn/v1/certificate/all?Mode=persistent&Limit=50")
    certs = r.get("Certificates", [])
    print(f"{len(certs)} persistent certificate(s):")
    for c in certs:
        print(f"  serial=...{str(c.get('SerialNumber'))[-6:]} name={c.get('DeviceName')!r} "
              f"expires={time.strftime('%Y-%m-%d', time.gmtime(c.get('ExpirationTime', 0)))} "
              f"features={json.dumps(c.get('Features'))}")


def cmd_cert_revoke(args):
    s = Session()
    key = load_or_create_key()
    r = s.call("DELETE", "/vpn/v1/certificate", {"ClientPublicKey": ed_public_pem(key)})
    print(f"Revoked {r.get('Count', 0)} certificate(s) for the probe key.")


def cmd_conf(args):
    """Write a wg-quick profile for one server using the registered key."""
    s = Session()
    key = load_or_create_key()
    priv, _, _ = wg_keys(key)
    data = fetch_logicals(s, "v1")
    srv = next((x for x in data["LogicalServers"] if x["Name"] == args.server), None)
    if not srv:
        raise SystemExit(f"No server named {args.server!r}")
    phys = [p for p in srv["Servers"] if p.get("Status", 1) == 1 and p.get("X25519PublicKey")]
    if not phys:
        raise SystemExit(f"{args.server} has no online physical server with a WireGuard key")
    p = phys[0]
    ipv6 = bool(srv.get("Features", 0) & 16)
    # Address/DNS are fixed by Proton for every WireGuard config.
    conf = (f"# {srv['Name']} ({srv.get('City')}, {srv.get('ExitCountry')}) - openwrt-protonvpn probe\n"
            f"[Interface]\nPrivateKey = {priv}\n"
            f"Address = 10.2.0.2/32{', 2a07:b944::2:2/128' if ipv6 else ''}\n"
            f"DNS = 10.2.0.1{', 2a07:b944::2:1' if ipv6 else ''}\n\n"
            f"[Peer]\nPublicKey = {p['X25519PublicKey']}\n"
            f"AllowedIPs = 0.0.0.0/0{', ::/0' if ipv6 else ''}\n"
            f"Endpoint = {p['EntryIP']}:51820\nPersistentKeepalive = 25\n")
    out = args.out or f"pvpn-{srv['Name'].replace('#', '-').lower()}.conf"
    write_private(out, conf)
    print(f"Wrote {out} (mode 0600, contains the private key - don't share it).")
    # Without a Bouncing label in the certificate, a physical server shared by
    # several logical servers may exit via a sibling's IP. Step 8 checks this.
    print(f"Expected exit IP {p.get('ExitIP')} (label {p.get('Label') or 'none'}); "
          f"compare with: curl -4 ifconfig.me")


def parse_conf(path):
    """The [Peer] PublicKey and Endpoint host of a wg-quick file."""
    peer = {}
    for line in open(path):
        k, _, v = (x.strip() for x in line.partition("="))
        if k == "PublicKey":  # partition splits on the first '=', so base64 padding survives
            peer["pub"] = v
        elif k == "Endpoint":
            peer["ip"] = v.rsplit(":", 1)[0].strip("[]")
    return peer


def cmd_check_conf(args):
    """Rebuild each downloaded dashboard config from the API and compare, to
    prove the router can generate them instead of downloading them."""
    s = Session()
    servers = fetch_logicals(s, "v1")["LogicalServers"]
    for path in args.files:
        peer = parse_conf(path)
        # Match key AND endpoint: Secure Core entries reuse their exit machine's key.
        hits = [(srv, ph) for srv in servers for ph in srv.get("Servers", [])
                if ph.get("X25519PublicKey") == peer.get("pub") and ph.get("EntryIP") == peer.get("ip")]
        if not hits:
            print(f"{path}: peer key not in the server list - generation would NOT match")
            continue
        names = sorted({srv["Name"] for srv, _ in hits})
        labels = sorted({ph.get("Label") or "-" for _, ph in hits})
        print(f"{path}: matches {', '.join(names)}; "
              f"labels {', '.join(labels)}; features "
              f"{','.join(features_of(hits[0][0].get('Features', 0))) or '-'}")


def cmd_report(_):
    """Sanitised summary of every call made so far - safe to paste back."""
    if not os.path.exists(LOG_FILE):
        raise SystemExit("Nothing recorded yet.")
    calls = [json.loads(line) for line in open(LOG_FILE)]
    print(json.dumps({"api": API, "appversion": APP_VERSION, "user_agent": USER_AGENT,
                      "python": platform.python_version(), "calls": calls}, indent=1))


def cmd_logout(_):
    s = Session()
    if s.uid:
        try:
            s.raw("DELETE", "/auth")
        except ApiError as e:
            print(f"Logout call failed ({e}); removing local session anyway.")
    s.clear()
    print("Logged out, local session removed.")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("login"); sp.add_argument("--username"); sp.set_defaults(f=cmd_login)
    sub.add_parser("refresh").set_defaults(f=cmd_refresh)
    sub.add_parser("account").set_defaults(f=cmd_account)
    sp = sub.add_parser("servers")
    sp.add_argument("--api", choices=["v1", "v2"], default="v1")
    sp.add_argument("--country", help="exit country code, e.g. CH")
    sp.add_argument("-v", "--verbose", action="store_true", help="list every server")
    sp.add_argument("--save", help="save the raw (public) server list to this file")
    sp.set_defaults(f=cmd_servers)
    sp = sub.add_parser("cert-create")
    sp.add_argument("--name", default="openwrt-protonvpn-probe")
    sp.add_argument("--days", type=int, default=1, help="lifetime; 365 is the maximum")
    sp.add_argument("--netshield", type=int, choices=[0, 1, 2], default=0,
                    help="0 off, 1 malware, 2 malware+ads+trackers")
    sp.add_argument("--moderate-nat", action="store_true")
    sp.add_argument("--nat-pmp", action="store_true", help="port forwarding")
    sp.add_argument("--no-accelerator", action="store_true")
    sp.add_argument("--renew", action="store_true", help="re-issue for the same key")
    sp.set_defaults(f=cmd_cert_create)
    sub.add_parser("certs").set_defaults(f=cmd_certs)
    sub.add_parser("cert-revoke").set_defaults(f=cmd_cert_revoke)
    sp = sub.add_parser("conf"); sp.add_argument("server"); sp.add_argument("--out")
    sp.set_defaults(f=cmd_conf)
    sp = sub.add_parser("check-conf", help="compare dashboard .conf files with the API")
    sp.add_argument("files", nargs="+"); sp.set_defaults(f=cmd_check_conf)
    sub.add_parser("report").set_defaults(f=cmd_report)
    sub.add_parser("logout").set_defaults(f=cmd_logout)
    args = p.parse_args()
    try:
        args.f(args)
    except ApiError as e:
        hint = {5003: "app version too old - see PVPN_CLIENT_VERSION",
                9100: "this call needs a 2FA-completed session",
                401: "session expired - run login again"}.get(e.code or e.status, "")
        raise SystemExit(f"API error: {e}{'  (' + hint + ')' if hint else ''}")


if __name__ == "__main__":
    main()
