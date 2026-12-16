#!/usr/bin/env python3
"""protonvpn - Proton VPN account, certificate and server list for wgswitch.

Router side of openwrt-protonvpn. Every fact this relies on is in
doc/PROTON_API.md; read it before changing anything here.

  protonvpn status                      JSON: account, certificate, settings, servers
  protonvpn login <username> [--hv-token T --hv-type TYPE] [--result FILE]
                                        password on stdin (never argv, never stored)
  protonvpn 2fa [--result FILE]         TOTP code on stdin
  protonvpn logout                      end the Proton session (the tunnel keeps working)
  protonvpn reset                       logout + revoke this router's certificate + delete the key
  protonvpn servers [--bg]              refresh the server list
  protonvpn apply [--bg]                make the certificate match the settings
  protonvpn maintain                    servers + apply (cron, every few hours)

State (root only): /etc/protonvpn/ holds the session tokens, the key and the
server index that the wgswitch provider renders configs from. The Proton
password is used once per login and never written anywhere.
"""

import argparse
import base64
import fcntl
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import syslog
import tempfile
import time
import traceback
import urllib.error
import urllib.request

import bcrypt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

API = os.environ.get("PROTONVPN_API", "https://vpn-api.proton.me")   # override: tests only
# Proton only serves VPN sessions to its own, current clients (code 5003 when
# outdated): these mirror its Linux client. doc/PROTON_API.md section 2.
CLIENT_VERSION = "7.0.0"
APP_VERSION = f"linux-vpn-gui@{CLIENT_VERSION}+{platform.machine().replace('_', '-')}"
USER_AGENT = f"ProtonVPN/{CLIENT_VERSION} (Linux; openwrt)"

ETC = os.environ.get("PROTONVPN_ETC", "/etc/protonvpn")
RUN = os.environ.get("PROTONVPN_RUN", "/var/run/protonvpn")
SESSION = os.path.join(ETC, "session.json")
KEY = os.path.join(ETC, "key.pem")              # Ed25519, registered with Proton
WG_KEY = os.path.join(ETC, "wg.key")            # its X25519 half, read by the provider
CERT = os.path.join(ETC, "cert.json")           # what Proton issued (no secrets)
INDEX = os.path.join(ETC, "servers.tsv")        # id, entry IP, server key: what render needs
SERVERS = os.path.join(RUN, "servers.json")     # what LuCI shows: the selected countries (tmpfs)
ALL = os.path.join(RUN, "all.json")             # every server, from the last download
JOB = os.path.join(RUN, "job.json")
LOCK = os.path.join(RUN, "lock")
PROVIDER_PREFIX = "protonvpn."

# A new key passes traffic after ~10 s and gets its NetShield DNS after
# ~30 s (doc/PROTON_API.md section 8).
SETTLE_S = int(os.environ.get("PROTONVPN_SETTLE", "30"))
CERT_DAYS = 365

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

# Proton's Features bits that the list keeps (LuCI reads them as one number:
# one field instead of five keeps the list small enough for ubus).
FEATURE_BITS = {1: "secure_core", 2: "tor", 4: "p2p", 8: "streaming", 16: "ipv6"}
FEATURE_MASK = sum(FEATURE_BITS)


class Error(Exception):
    """A failure with a message fit for the user (no secrets)."""


class ApiError(Error):
    def __init__(self, status, body):
        self.status = status
        self.body = body if isinstance(body, dict) else {}
        self.code = self.body.get("Code")
        super().__init__(f"Proton API: HTTP {status}, code {self.code}: {self.body.get('Error', '')}".strip())


def log(msg, level=syslog.LOG_INFO):
    syslog.syslog(level, msg)


# ---------------------------------------------------------------- files

def write_private(path, data):
    """Atomic write, owner-only from the first byte."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w" if isinstance(data, str) else "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def uci_get(option, default=""):
    p = subprocess.run(["uci", "-q", "get", f"protonvpn.main.{option}"], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 and p.stdout.strip() else default


def uci_list(option):
    """A uci list option (country codes, server ids: never contain spaces)."""
    return uci_get(option).split()


def wanted_features():
    """Certificate Features from the settings, as Proton's clients send them
    (doc/PROTON_API.md section 6). Moderate NAT and NAT-PMP exclude each other,
    which the API doesn't enforce, so it's enforced here."""
    moderate, pmp = uci_get("moderate_nat", "0") == "1", uci_get("nat_pmp", "0") == "1"
    if moderate and pmp:
        raise Error("Moderate NAT and NAT-PMP can't be on together")
    level = uci_get("netshield", "0")
    return {"NetShieldLevel": int(level) if level in ("0", "1", "2") else 0,
            "RandomNAT": not moderate,                       # RandomNAT=false is Moderate NAT
            "PortForwarding": pmp,
            "SplitTCP": uci_get("accelerator", "1") == "1"}  # SplitTCP is VPN Accelerator


class Lock:
    """One API operation at a time (logins, rotations, list refreshes)."""

    def __enter__(self):
        os.makedirs(RUN, mode=0o700, exist_ok=True)
        self.f = open(LOCK, "w")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.f.close()
            raise Error("another Proton VPN operation is running; try again shortly")
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


# ---------------------------------------------------------------- HTTP

class Session:
    def __init__(self):
        s = read_json(SESSION, {})
        self.uid, self.access, self.refresh_token = s.get("UID"), s.get("AccessToken"), s.get("RefreshToken")
        self.username, self.scopes = s.get("Username", ""), s.get("Scopes", [])

    @property
    def logged_in(self):
        return bool(self.uid) and "vpn" in self.scopes

    def save(self):
        write_private(SESSION, json.dumps({
            "UID": self.uid, "AccessToken": self.access, "RefreshToken": self.refresh_token,
            "Username": self.username, "Scopes": self.scopes}))

    def clear(self):
        self.uid = self.access = self.refresh_token = None
        self.scopes = []
        if os.path.exists(SESSION):
            os.remove(SESSION)

    def raw(self, method, route, body=None, headers=None):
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
                payload, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            payload, status = e.read(), e.code
        except (urllib.error.URLError, OSError) as e:
            raise Error(f"can't reach Proton ({getattr(e, 'reason', e)})")
        try:
            parsed = json.loads(payload or b"{}")
        except ValueError:
            parsed = {"Error": "unexpected response"}
        if status >= 400 or parsed.get("Code") not in (1000, 1001, None):
            raise ApiError(status, parsed)
        return parsed

    def call(self, method, route, body=None, headers=None):
        """Authenticated call: refreshes the tokens once on 401."""
        if not self.uid:
            raise Error("not signed in to Proton")
        try:
            return self.raw(method, route, body, headers)
        except ApiError as e:
            if e.status != 401 or not self.refresh_token:
                raise
            self.refresh()
            return self.raw(method, route, body, headers)

    def refresh(self):
        try:
            r = self.raw("POST", "/auth/refresh", {
                "ResponseType": "token", "GrantType": "refresh_token",
                "RefreshToken": self.refresh_token, "RedirectURI": "http://protonmail.ch"})
        except ApiError:
            self.clear()
            raise Error("the Proton session has ended; sign in again")
        # Proton rotates the refresh token on every use: keep the newest.
        self.access, self.refresh_token = r["AccessToken"], r["RefreshToken"]
        self.scopes = r.get("Scopes", self.scopes)
        self.save()


# ---------------------------------------------------------------- SRP
# Proton's SRP-6a variant: 2048-bit, little-endian, PMHash.
# doc/PROTON_API.md section 3; tested by probe/selftest.py.

SRP_LEN = 256


def pmhash(data):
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
        raise Error(f"account auth version {version} is too old: sign in once on proton.me first")
    bsalt = bcrypt_b64((salt + b"proton")[:16])[:22]
    return pmhash(bcrypt.hashpw(password[:72], b"$2y$10$" + bsalt) + modulus_bytes)


def srp_proofs(password, modulus_bytes, salt, server_ephemeral, version):
    """Returns (client_ephemeral, client_proof, expected_server_proof)."""
    N, g = to_int(modulus_bytes), 2
    k = to_int(pmhash(g.to_bytes(SRP_LEN, "little") + to_bytes(N)))
    a = secrets.randbits(256) | (1 << 255)
    A = pow(g, a, N)
    B = to_int(server_ephemeral)
    if B % N == 0:
        raise Error("invalid SRP challenge from the server")
    u = to_int(pmhash(to_bytes(A) + to_bytes(B)))
    if u == 0:
        raise Error("invalid SRP challenge from the server")
    x = to_int(hash_password(password, salt, to_bytes(N), version))
    S = pow((B - k * pow(g, x, N)) % N, a + u * x, N)
    K = to_bytes(S)
    M = pmhash(to_bytes(A) + to_bytes(B) + K)
    return to_bytes(A), M, pmhash(to_bytes(A) + M + K)


def cleartext_body(armored):
    """The text a PGP cleartext signature covers (RFC 4880 7.1). Exactly one
    signed message, nothing before it, only Hash: headers: anything else is
    refused rather than guessed at."""
    lines = armored.replace("\r\n", "\n").strip().split("\n")
    if (lines[0] != "-----BEGIN PGP SIGNED MESSAGE-----"
            or armored.count("-----BEGIN PGP SIGNED MESSAGE-----") != 1
            or armored.count("-----BEGIN PGP SIGNATURE-----") != 1 or "" not in lines):
        raise Error("Proton's SRP modulus isn't a single signed message; refusing to sign in")
    blank, end = lines.index(""), lines.index("-----BEGIN PGP SIGNATURE-----")
    if blank > end or not all(h.startswith("Hash: ") for h in lines[1:blank]):
        raise Error("Proton's SRP modulus isn't a single signed message; refusing to sign in")
    return "\n".join(ln[2:] if ln.startswith("- ") else ln for ln in lines[blank + 1:end])


def verify_modulus(armored):
    """Proton signs the modulus; refuse anything gpgv doesn't verify."""
    with tempfile.TemporaryDirectory() as tmp:
        body = SRP_MODULUS_KEY.split("\n\n", 1)[1].rsplit("\n=", 1)[0]
        keyring = os.path.join(tmp, "modulus.gpg")
        with open(keyring, "wb") as f:
            f.write(base64.b64decode(body))           # gpgv reads binary keyrings only
        signed = os.path.join(tmp, "modulus.asc")
        with open(signed, "w") as f:
            f.write(armored)
        p = subprocess.run(["gpgv", "--homedir", tmp, "--keyring", keyring, "--status-fd", "2",
                            "--output", "-", signed], capture_output=True, text=True)
    valid = [ln.split() for ln in p.stderr.splitlines() if ln.startswith("[GNUPG:] VALIDSIG ")]
    if p.returncode != 0 or not valid or valid[0][-1].lower() != SRP_MODULUS_FINGERPRINT:
        raise Error("Proton's SRP modulus signature didn't verify; refusing to sign in")
    # OpenWrt's gpgv (gpgv2 on 25.12) verifies but writes nothing for
    # "--output -", so the signed text comes from the message itself; where
    # gpgv does print it, the two must agree.
    text = cleartext_body(armored).strip()
    if p.stdout.strip() and p.stdout.strip() != text:
        raise Error("Proton's SRP modulus doesn't match what gpgv verified; refusing to sign in")
    modulus = base64.b64decode(text)
    if len(modulus) != 256 or not modulus[0] & 1:         # little-endian: odd, 2048-bit
        raise Error("Proton's SRP modulus isn't a 2048-bit odd number; refusing to sign in")
    return modulus


# ---------------------------------------------------------------- keys

def new_key():
    return Ed25519PrivateKey.generate()


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def load_key(path=KEY):
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except OSError:
        return None


def wg_keys(ed_key):
    """WireGuard uses the X25519 key derived from the Ed25519 seed
    (libsodium crypto_sign_ed25519_sk_to_curve25519). Returns
    (private b64, public b64, public raw)."""
    seed = ed_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    pub = X25519PrivateKey.from_private_bytes(bytes(h)).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(bytes(h)).decode(), base64.b64encode(pub).decode(), pub


def public_pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# ---------------------------------------------------------------- account

def result(out, path):
    """Login results go to a file when asked (the rpcd plugin writes the
    password to our stdin, so it can't read our stdout)."""
    text = json.dumps(out)
    if path:
        write_private(path, text)
    print(text)


def cmd_login(args):
    password = sys.stdin.buffer.readline().rstrip(b"\r\n")
    if not password:
        raise Error("no password given")
    with Lock():
        s = Session()
        if s.uid:
            try:
                s.raw("DELETE", "/auth")
            except Error:
                pass
            s.clear()
        extra = {}
        if args.hv_token:
            extra = {"x-pm-human-verification-token": args.hv_token,
                     "x-pm-human-verification-token-type": args.hv_type or "captcha"}
        try:
            info = s.raw("POST", "/auth/info", {"Username": args.username}, extra)
            A, M, expected = srp_proofs(password, verify_modulus(info["Modulus"]),
                                        base64.b64decode(info["Salt"]),
                                        base64.b64decode(info["ServerEphemeral"]), info["Version"])
            auth = s.raw("POST", "/auth", {
                "Username": args.username, "ClientEphemeral": base64.b64encode(A).decode(),
                "ClientProof": base64.b64encode(M).decode(), "SRPSession": info["SRPSession"]}, extra)
        except ApiError as e:
            if e.code in (9001, 12087):
                d = e.body.get("Details") or {}
                url, token = d.get("WebUrl", ""), d.get("HumanVerificationToken", "")
                methods = url.split("methods=", 1)[-1].split("&")[0].split(",") if "methods=" in url else []
                kind = "captcha" if "captcha" in methods else \
                    ",".join(m for m in ("ownership-email", "ownership-sms") if m in methods)
                return result({"need": "verification", "url": url, "token": token, "type": kind}, args.result)
            if e.code == 8002:
                raise Error("wrong username or password")
            raise
        if base64.b64decode(auth["ServerProof"]) != expected:
            raise Error("Proton's server proof didn't match; not trusting this session")
        s.uid, s.access, s.refresh_token = auth["UID"], auth["AccessToken"], auth["RefreshToken"]
        s.username, s.scopes = args.username, auth.get("Scopes", [])
        s.save()
        if "twofactor" in s.scopes:
            # 2FA.Enabled: bit 1 TOTP, bit 2 FIDO2; a router can only do TOTP.
            if not (auth.get("2FA") or {}).get("Enabled", 1) & 1:
                s.clear()
                raise Error("this account only has security-key 2FA; add an authenticator app to sign in here")
            return result({"need": "2fa"}, args.result)
        # no username: syslog is often shared when asking for help
        log("signed in to Proton")
        result({"ok": True}, args.result)


def cmd_2fa(args):
    code = sys.stdin.readline().strip()
    with Lock():
        s = Session()
        if not s.uid or "twofactor" not in s.scopes:
            raise Error("no sign-in waiting for a 2FA code")
        try:
            r = s.raw("POST", "/auth/2fa", {"TwoFactorCode": code})
        except ApiError:
            raise Error("that 2FA code wasn't accepted")
        s.scopes = r.get("Scopes", s.scopes)
        s.save()
        log("signed in to Proton")
        result({"ok": True}, args.result)


def cmd_logout(_):
    with Lock():
        s = Session()
        if s.uid:
            try:
                s.raw("DELETE", "/auth")
            except Error:
                pass
        s.clear()
    print(json.dumps({"ok": True}))


def cmd_reset(_):
    """Sign out and remove this router's configuration from the account."""
    with Lock():
        s = Session()
        key = load_key()
        if key and s.logged_in:
            try:
                s.call("DELETE", "/vpn/v1/certificate", {"ClientPublicKey": public_pem(key)})
            except Error as e:
                log(f"couldn't revoke the certificate: {e}", syslog.LOG_WARNING)
        for path in (KEY, WG_KEY, CERT):
            if os.path.exists(path):
                os.remove(path)
        if s.uid:
            try:
                s.raw("DELETE", "/auth")
            except Error:
                pass
        s.clear()
    print(json.dumps({"ok": True}))


# ---------------------------------------------------------------- servers

def machine_id(names):
    """A machine is named after its lowest-numbered logical server, made safe
    for wgswitch profile names: "AU#200" -> "AU-200"."""
    def order(n):
        base, _, num = n.partition("#")
        return (base, int(num) if num.isdigit() else 0, n)
    return min(names, key=order).replace("#", "-")


def build_machines(logicals, max_tier):
    """Group logical servers by physical machine: (EntryIP, X25519 key) is one
    WireGuard peer, whichever logical name is picked (doc/PROTON_API.md 5, 8)."""
    machines = {}
    for srv in logicals:
        if srv.get("Tier", 99) > max_tier:
            continue
        for ph in srv.get("Servers", []):
            if not ph.get("X25519PublicKey") or not ph.get("EntryIP"):
                continue
            m = machines.setdefault((ph["EntryIP"], ph["X25519PublicKey"]), {
                "names": [], "exit_country": srv.get("ExitCountry"), "entry_country": srv.get("EntryCountry"),
                "city": srv.get("City") or "", "state": srv.get("State") or "", "features": 0,
                "loads": [], "scores": [], "online": False, "tier": srv.get("Tier", 0)})
            m["names"].append(srv["Name"])
            m["features"] |= srv.get("Features", 0)
            # Proton reports load and score per name, and the names on one
            # machine differ (load: median 9 points, Secure Core up to 78;
            # doc/PROTON_API.md 5): keep them all for the range.
            m["loads"].append(srv.get("Load") or 0)
            if srv.get("Score") is not None:
                m["scores"].append(srv["Score"])
            m["online"] |= srv.get("Status", 1) == 1 and ph.get("Status", 1) == 1
    out = []
    for (entry_ip, pub), m in machines.items():
        out.append(dict(m, id=machine_id(m["names"]), entry_ip=entry_ip, pub=pub,
                        names=sorted(set(m["names"]))))
    # Two machines can't share an id: keep the first, suffix the rest.
    seen = {}
    for m in sorted(out, key=lambda x: (x["id"], x["entry_ip"])):
        n = seen.get(m["id"], 0)
        seen[m["id"]] = n + 1
        if n:
            m["id"] = f"{m['id']}-{n}"
    return out


def pack_names(names):
    """Names as one string, a repeated prefix written once:
    ["AU#200", "AU#201", "AU#262"] -> "AU#200 201 262". The server names are
    most of the list, and the list must fit one ubus message (LuCI unpacks)."""
    out, prefix = [], None
    for n in names:
        base, sep, num = n.partition("#")
        if sep and base == prefix and num.isdigit():
            out.append(num)
        else:
            out.append(n)
            prefix = base if sep else None
    return " ".join(out)


def spread(values, digits, min_gap):
    """Average (what the list sorts by: the best single figure for one
    machine) plus [lowest, highest] when the names differ by more than
    min_gap; the range is left out otherwise."""
    if not values:
        return {"avg": None}
    out = {"avg": round(sum(values) / len(values), digits)}
    if max(values) - min(values) > min_gap:
        out["range"] = [round(min(values), digits), round(max(values), digits)]
    return out


def make_listing(plan, max_tier, machines):
    """What LuCI shows. It travels in one ubus message (1 MiB at most), so
    no field is spent on what the page doesn't need."""
    rows = []
    for m in machines:
        load, score = spread(m["loads"], 0, 0), spread(m["scores"], 2, 0.01)
        row = {k: m[k] for k in ("id", "exit_country", "entry_country", "city", "state", "online")}
        row.update(names=pack_names(m["names"]), features=m["features"] & FEATURE_MASK,
                   load=int(load["avg"] or 0), score=score["avg"])
        if "range" in load:
            row["load_range"] = [int(v) for v in load["range"]]
        if "range" in score:
            row["score_range"] = score["range"]
        rows.append(row)
    return {"updated": int(time.time()), "plan": plan, "max_tier": max_tier, "free": max_tier == 0,
            "machines": rows}


def listing_json(listing):
    return json.dumps(listing, separators=(",", ":"))


def refresh_servers(s):
    account = s.call("GET", "/vpn/v2").get("VPN", {})
    max_tier = account.get("MaxTier", 0)
    loc = s.call("GET", "/vpn/v1/location")
    netzone = ".".join(loc.get("IP", "0.0.0.0").split(".")[:3] + ["0"])
    data = s.call("GET", "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true",
                  headers={"x-pm-netzone": netzone})
    machines = build_machines(data.get("LogicalServers", []), max_tier)
    # The index survives reboots so the tunnel can reconnect before the API
    # is reachable; it only changes when Proton adds or moves machines.
    index = "".join(f"{m['id']}\t{m['entry_ip']}\t{m['pub']}\n"
                    for m in sorted(machines, key=lambda x: x["id"]))
    try:
        with open(INDEX) as f:
            unchanged = f.read() == index
    except OSError:
        unchanged = False
    if not unchanged:
        write_private(INDEX, index)
    listing = make_listing(account.get("PlanTitle") or account.get("PlanName"), max_tier, machines)
    write_private(ALL, listing_json(listing))
    write_view(listing)
    log(f"server list: {len(machines)} machines on the {listing['plan']} plan")
    return listing


def write_view(listing):
    """The part of the list LuCI shows: the countries selected in uci
    (protonvpn.main.country; none selected = all) plus starred servers
    wherever they are, and a count per country for the country picker.
    Rebuilt from all.json when the selection changes, without asking Proton."""
    selected, starred = set(uci_list("country")), set(uci_list("favourite"))
    countries = {}
    for m in listing["machines"]:
        countries[m["exit_country"]] = countries.get(m["exit_country"], 0) + 1
    view = dict(listing, total=len(listing["machines"]), countries=countries, selected=sorted(selected),
                machines=[m for m in listing["machines"]
                          if not selected or m["exit_country"] in selected or m["id"] in starred])
    write_private(SERVERS, listing_json(view))
    return view


# ---------------------------------------------------------------- certificate

def issue(s, key, features, renew):
    body = {"ClientPublicKey": public_pem(key), "Mode": "persistent",
            "DeviceName": uci_get("device_name", f"OpenWrt {platform.node()}"),
            "Duration": f"{CERT_DAYS * 24 * 60} min", "Features": features}
    if renew:
        body["Renew"] = True
    try:
        r = s.call("POST", "/vpn/v1/certificate", body)
    except ApiError as e:
        if e.code == 2028:
            raise Error("Proton is rate-limiting new certificates; try again in a minute")
        raise
    _, _, pub = wg_keys(key)
    if r.get("ClientKeyFingerprint") != base64.b64encode(hashlib.sha512(pub).digest()).decode():
        raise Error("Proton's certificate doesn't match our key")
    return {"features": features, "expires": r.get("ExpirationTime"), "refresh": r.get("RefreshTime"),
            "issued": int(time.time())}


def install_key(key, cert):
    write_private(WG_KEY, wg_keys(key)[0] + "\n")
    write_private(KEY, key_pem(key))
    write_private(CERT, json.dumps(cert))


def wgswitch_connected_here():
    p = subprocess.run(["wgswitch", "status", "--json"], capture_output=True, text=True)
    try:
        st = json.loads(p.stdout)
    except ValueError:
        return False
    return bool(st.get("enabled")) and str(st.get("profile", "")).startswith(PROVIDER_PREFIX)


def apply(s, progress):
    """Make the certificate match the settings. Proton's servers keep a key's
    original features (doc/PROTON_API.md 8), so a settings change means a new
    key: issue, let it settle, reconnect, then revoke the old one. Renewing in
    place is only for extending the lifetime."""
    want = wanted_features()
    key, cert = load_key(), read_json(CERT, {})
    if key and cert.get("features") == want:
        if time.time() < (cert.get("refresh") or 0):
            return "up to date"
        progress("renewing the certificate")
        install_key(key, issue(s, key, want, renew=True))
        return "certificate renewed"
    progress("creating a new key and certificate")
    new = new_key()
    new_cert = issue(s, new, want, renew=False)
    old = key
    install_key(new, new_cert)
    # A connect before the key has settled handshakes but passes nothing,
    # so the job only finishes once the key is usable.
    progress(f"waiting {SETTLE_S} s for the new key to reach Proton's servers")
    time.sleep(SETTLE_S)
    if old and wgswitch_connected_here():
        progress("reconnecting with the new key")
        if subprocess.run(["wgswitch", "reconnect"], capture_output=True).returncode != 0:
            log("reconnecting with the new key failed; see wgswitch status", syslog.LOG_WARNING)
    if old:
        try:
            s.call("DELETE", "/vpn/v1/certificate", {"ClientPublicKey": public_pem(old)})
        except Error as e:
            log(f"couldn't revoke the previous certificate: {e}", syslog.LOG_WARNING)
    log("Proton certificate issued for the current settings")
    return "new key in use" if old else "key created"


# ---------------------------------------------------------------- jobs

def job_write(name, state, message):
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    with open(JOB + ".tmp", "w") as f:
        json.dump({"job": name, "state": state, "message": message, "ts": int(time.time())}, f)
    os.replace(JOB + ".tmp", JOB)


def run_job(name, fn, background):
    """Run fn(progress) now, or detached when background (LuCI: rpcd would
    cut a 30 s rotation off)."""
    if background:
        if os.fork():
            print(json.dumps({"queued": name}))
            return
        os.setsid()
        if os.fork():
            os._exit(0)
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
    try:
        with Lock():
            job_write(name, "running", "")
            msg = fn(lambda m: job_write(name, "running", m))
        job_write(name, "done", msg)
        if not background:
            print(json.dumps({"ok": True, "message": msg}))
    except Error as e:
        job_write(name, "failed", str(e))
        log(f"{name}: {e}", syslog.LOG_ERR)
        if background:
            os._exit(1)
        raise
    if background:
        os._exit(0)


def cmd_servers(args):
    # --cached: the country selection changed; the last download has everything
    if args.cached and os.path.exists(ALL):
        view = write_view(read_json(ALL))
        print(json.dumps({"ok": True, "shown": len(view["machines"]), "total": view["total"]}))
        return
    run_job("servers", lambda progress: f"{len(refresh_servers(Session())['machines'])} machines",
            args.bg)


def cmd_apply(args):
    run_job("apply", lambda progress: apply(Session(), progress), args.bg)


def cmd_maintain(_):
    """Periodic upkeep: keeps the session alive (it expires after 30 days
    unused), the list current and the certificate renewed."""
    s = Session()
    if not s.logged_in:
        return

    def upkeep(progress):
        refresh_servers(s)
        return apply(s, progress)
    run_job("maintain", upkeep, False)


def cmd_status(_):
    s, cert = Session(), read_json(CERT, {})
    listing = read_json(SERVERS, {})
    try:
        want, want_err = wanted_features(), None
    except Error as e:
        want, want_err = None, str(e)
    print(json.dumps({
        "signed_in": s.logged_in, "pending_2fa": bool(s.uid) and "twofactor" in s.scopes,
        "username": s.username, "plan": listing.get("plan"), "free": listing.get("free"),
        "certificate": {"present": os.path.exists(KEY) and bool(cert), "expires": cert.get("expires"),
                        "features": cert.get("features"),
                        "matches_settings": bool(cert) and cert.get("features") == want},
        "settings_error": want_err,
        "servers": {"updated": listing.get("updated"), "shown": len(listing.get("machines", [])),
                    "machines": listing.get("total", len(listing.get("machines", [])))},
        "job": read_json(JOB),
    }))


def main():
    syslog.openlog("protonvpn", 0, syslog.LOG_DAEMON)
    os.umask(0o077)
    p = argparse.ArgumentParser(prog="protonvpn", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status").set_defaults(f=cmd_status)
    sp = sub.add_parser("login")
    sp.add_argument("username")
    sp.add_argument("--hv-token", default="")
    sp.add_argument("--hv-type", default="")
    sp.add_argument("--result")
    sp.set_defaults(f=cmd_login)
    sp = sub.add_parser("2fa"); sp.add_argument("--result"); sp.set_defaults(f=cmd_2fa)
    sub.add_parser("logout").set_defaults(f=cmd_logout)
    sub.add_parser("reset").set_defaults(f=cmd_reset)
    for name, fn in (("servers", cmd_servers), ("apply", cmd_apply)):
        sp = sub.add_parser(name); sp.add_argument("--bg", action="store_true"); sp.set_defaults(f=fn)
        if name == "servers":
            sp.add_argument("--cached", action="store_true")
    sub.add_parser("maintain").set_defaults(f=cmd_maintain)
    args = p.parse_args()
    if os.geteuid() != 0 and not os.environ.get("PROTONVPN_ETC"):
        sys.exit("protonvpn: must run as root")
    try:
        args.f(args)
    except Error as e:
        fail(args, str(e))
    except Exception as e:
        # anything unforeseen still reaches LuCI and the log: the exception
        # type and where it happened, no values (they could hold secrets)
        where = traceback.extract_tb(e.__traceback__)[-1]
        msg = f"internal error: {type(e).__name__} in {where.name}() line {where.lineno}"
        log(f"{args.cmd}: {msg}", syslog.LOG_ERR)
        fail(args, msg + "; please report it")


def fail(args, message):
    out = {"error": message}
    if getattr(args, "result", None):
        write_private(args.result, json.dumps(out))
    print(json.dumps(out))
    sys.exit(1)


if __name__ == "__main__":
    main()
