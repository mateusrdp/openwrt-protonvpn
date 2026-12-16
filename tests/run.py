#!/usr/bin/env python3
"""Offline tests for the router side: protonvpn (helper) and the wgswitch provider.

    python3 -I tests/run.py <python-proton-core checkout> [-v]

A fake Proton API runs on localhost. It does real SRP with Proton's own
reference server (python-proton-core tests/testserver.py) and serves a
modulus genuinely signed by Proton's key (from the same tests), so login is
exercised end to end, signature check included. `uci` and `wgswitch` are
stand-ins on PATH. No account, no network, no root.

Every key here is generated at run time.
"""
import base64
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(ROOT, "protonvpn/files/protonvpn.py")
PROVIDER = os.path.join(ROOT, "protonvpn/files/provider.sh")
CORE = os.path.abspath(sys.argv[1])
VERBOSE = "-v" in sys.argv
sys.path.insert(0, CORE)
sys.path.insert(0, os.path.join(CORE, "tests"))
from testdata import modulus_instances  # noqa: E402
from testserver import TestServer  # noqa: E402

spec = importlib.util.spec_from_file_location("pv", HELPER)
pv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pv)

USER, PASSWORD, TOTP = "alice", "correct horse battery staple", "123456"
SIGNED = next(m for m in modulus_instances if m["Exception"] is None)
MODULUS = base64.b64decode(SIGNED["Decoded"])
SALT = os.urandom(10)
VERIFIER = pv.to_bytes(pow(2, pv.to_int(pv.hash_password(PASSWORD.encode(), SALT, MODULUS, 4)),
                           pv.to_int(MODULUS)))


def wgkey():
    return base64.b64encode(os.urandom(32)).decode()


# ---------------------------------------------------------------- fake Proton

class Proton:
    """State of the fake account; tests flip the switches."""

    def __init__(self):
        self.twofa = False
        self.want_hv = False
        self.max_tier = 2
        self.rate_limited = False
        self.certs = {}            # public PEM -> request body
        self.revoked = []
        self.calls = []
        self.tokens = {}           # access token -> scopes
        self.refresh_tokens = set()
        self.srp = None
        self.expire_access = False
        self.drop_modulus = False
        k1, k2, k3 = wgkey(), wgkey(), wgkey()
        self.logicals = [
            {"Name": "CH#2", "EntryCountry": "CH", "ExitCountry": "CH", "City": "Zurich", "Tier": 2,
             "Features": 4 | 16, "Status": 1, "Load": 30, "Score": 1.5,
             "Servers": [{"EntryIP": "10.9.0.1", "ExitIP": "10.9.0.1", "X25519PublicKey": k1, "Label": "1", "Status": 1}]},
            {"Name": "CH#10", "EntryCountry": "CH", "ExitCountry": "CH", "City": "Zurich", "Tier": 2,
             "Features": 4, "Status": 1, "Load": 40, "Score": 1.2,
             "Servers": [{"EntryIP": "10.9.0.1", "ExitIP": "10.9.0.1", "X25519PublicKey": k1, "Label": "2", "Status": 1}]},
            {"Name": "IS-CH#1", "EntryCountry": "IS", "ExitCountry": "CH", "City": "Zurich", "Tier": 2,
             "Features": 1, "Status": 1, "Load": 10, "Score": 2.5,
             "Servers": [{"EntryIP": "10.9.1.1", "ExitIP": "10.9.0.1", "X25519PublicKey": k1, "Label": "", "Status": 1}]},
            {"Name": "NL-FREE#7", "EntryCountry": "NL", "ExitCountry": "NL", "City": "Amsterdam", "Tier": 0,
             "Features": 0, "Status": 1, "Load": 80, "Score": 3.0,
             "Servers": [{"EntryIP": "10.9.2.1", "ExitIP": "10.9.2.1", "X25519PublicKey": k2, "Label": "0", "Status": 1}]},
            {"Name": "DE#5", "EntryCountry": "DE", "ExitCountry": "DE", "City": "Berlin", "Tier": 2,
             "Features": 8, "Status": 0, "Load": 0, "Score": 9.0,
             "Servers": [{"EntryIP": "10.9.3.1", "ExitIP": "10.9.3.1", "X25519PublicKey": k3, "Label": "", "Status": 0}]},
        ]


P = Proton()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def scopes(self):
        tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        if P.expire_access and tok in P.tokens:
            del P.tokens[tok]
            P.expire_access = False
        return P.tokens.get(tok)

    def handle_any(self, method):
        route = self.path.split("?")[0]
        body = self.body() if method in ("POST", "DELETE") else {}
        P.calls.append((method, route, body, self.headers))  # case-insensitive .get
        if not self.headers.get("x-pm-appversion", "").startswith("linux-vpn-gui@"):
            return self.reply(400, {"Code": 5003, "Error": "App version not supported"})
        if route == "/auth/info":
            if P.want_hv and self.headers.get("x-pm-human-verification-token") != "hv-token":
                return self.reply(422, {"Code": 9001, "Error": "Human verification required", "Details": {
                    "HumanVerificationToken": "hv-token",
                    "WebUrl": "https://verify.example/?methods=captcha,email&token=hv-token"}})
            P.srp = TestServer()
            P.srp.setup(body["Username"], MODULUS, VERIFIER)
            info = {"Code": 1000, "Modulus": SIGNED["SignedModulus"], "Version": 4,
                    "ServerEphemeral": base64.b64encode(P.srp.get_challenge()).decode(),
                    "Salt": base64.b64encode(SALT).decode(), "SRPSession": "srp-1"}
            if P.drop_modulus:
                del info["Modulus"]
            return self.reply(200, info)
        if route == "/auth" and method == "POST":
            proof = P.srp.process_challenge(base64.b64decode(body["ClientEphemeral"]),
                                            base64.b64decode(body["ClientProof"]))
            if proof is None or not P.srp.get_authenticated():
                return self.reply(422, {"Code": 8002, "Error": "Incorrect login credentials"})
            scopes = ["self", "parent", "user", "twofactor"] if P.twofa else ["self", "user", "loggedin", "vpn"]
            tok, ref = "acc-" + wgkey(), "ref-" + wgkey()
            P.tokens[tok] = scopes
            P.refresh_tokens.add(ref)
            return self.reply(200, {"Code": 1000, "UID": "uid-1", "AccessToken": tok, "RefreshToken": ref,
                                    "Scopes": scopes, "ServerProof": base64.b64encode(proof).decode(),
                                    "2FA": {"Enabled": 1 if P.twofa else 0}})
        if route == "/auth" and method == "DELETE":
            return self.reply(200, {"Code": 1000})
        if route == "/auth/refresh":
            if body.get("RefreshToken") not in P.refresh_tokens:
                return self.reply(422, {"Code": 10013, "Error": "Invalid refresh token"})
            P.refresh_tokens.discard(body["RefreshToken"])
            tok, ref = "acc-" + wgkey(), "ref-" + wgkey()
            P.tokens[tok] = ["self", "user", "loggedin", "vpn"]
            P.refresh_tokens.add(ref)
            return self.reply(200, {"Code": 1000, "AccessToken": tok, "RefreshToken": ref,
                                    "Scopes": P.tokens[tok], "ExpiresIn": 2592000})
        scopes = self.scopes()
        if scopes is None:
            return self.reply(401, {"Code": 401, "Error": "Invalid access token"})
        if route == "/auth/2fa":
            if body.get("TwoFactorCode") != TOTP:
                return self.reply(422, {"Code": 8002, "Error": "Incorrect code"})
            tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
            P.tokens[tok] = ["self", "user", "loggedin", "vpn"]
            return self.reply(200, {"Code": 1000, "Scopes": P.tokens[tok]})
        if "vpn" not in scopes:
            return self.reply(403, {"Code": 9100, "Error": "2FA required"})
        if route == "/vpn/v2":
            return self.reply(200, {"Code": 1000, "VPN": {"MaxTier": P.max_tier, "PlanTitle": "Test Plan",
                                                          "Name": "ovpn-user", "Password": "ovpn-pass"}})
        if route == "/vpn/v1/location":
            return self.reply(200, {"Code": 1000, "IP": "203.0.113.7", "Country": "AU"})
        if route == "/vpn/v1/logicals":
            return self.reply(200, {"Code": 1000, "LogicalServers": P.logicals})
        if route == "/vpn/v1/certificate" and method == "POST":
            if P.rate_limited:
                return self.reply(429, {"Code": 2028, "Error": "Too many certificates generated"})
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pub = serialization.load_pem_public_key(body["ClientPublicKey"].encode())
            assert isinstance(pub, Ed25519PublicKey)
            P.certs[body["ClientPublicKey"]] = body
            # The fingerprint Proton returns: SHA-512 of the derived X25519 key.
            from nacl.bindings import crypto_sign_ed25519_pk_to_curve25519
            x = crypto_sign_ed25519_pk_to_curve25519(pub.public_bytes(serialization.Encoding.Raw,
                                                                       serialization.PublicFormat.Raw))
            now = int(time.time())
            return self.reply(200, {"Code": 1000, "SerialNumber": "s", "Features": body["Features"],
                                    "ClientKeyFingerprint": base64.b64encode(hashlib.sha512(x).digest()).decode(),
                                    "ExpirationTime": now + 365 * 86400, "RefreshTime": now + 270 * 86400,
                                    "Mode": "persistent"})
        if route == "/vpn/v1/certificate" and method == "DELETE":
            P.revoked.append(body.get("ClientPublicKey"))
            return self.reply(200, {"Code": 1000, "Count": 1})
        return self.reply(404, {"Code": 404, "Error": "not found"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_DELETE(self):
        self.handle_any("DELETE")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()

# ---------------------------------------------------------------- sandbox

TMP = tempfile.mkdtemp()
ETC, RUN, BIN = (os.path.join(TMP, d) for d in ("etc", "run", "bin"))
os.makedirs(BIN)
UCI = os.path.join(TMP, "uci.json")
WGS = os.path.join(TMP, "wgswitch.json")
with open(os.path.join(BIN, "uci"), "w") as f:
    f.write(f"""#!/usr/bin/env python3
import json, sys
a = [x for x in sys.argv[1:] if x != "-q"]
d = json.load(open("{UCI}"))
if a[0] == "get":
    v = d.get(a[1].split(".")[-1])
    if v in (None, "", []): sys.exit(1)
    print(" ".join(v) if isinstance(v, list) else v)
""")
with open(os.path.join(BIN, "wgswitch"), "w") as f:
    f.write(f"""#!/usr/bin/env python3
import json, sys
d = json.load(open("{WGS}"))
d["calls"].append(sys.argv[1:]); json.dump(d, open("{WGS}", "w"))
if sys.argv[1:] == ["status", "--json"]: print(json.dumps(d["status"]))
""")
for n in ("uci", "wgswitch"):
    os.chmod(os.path.join(BIN, n), 0o755)

ENV = dict(os.environ, PATH=f"{BIN}:{os.environ['PATH']}", PROTONVPN_ETC=ETC, PROTONVPN_RUN=RUN,
           PROTONVPN_API=f"http://127.0.0.1:{server.server_address[1]}", PROTONVPN_SETTLE="0")


def uci(**opts):
    d = {"netshield": "0", "moderate_nat": "0", "nat_pmp": "0", "accelerator": "1", "favourite": []}
    d.update(opts)
    with open(UCI, "w") as f:
        json.dump(d, f)


def wgswitch(enabled=False, profile=""):
    with open(WGS, "w") as f:
        json.dump({"status": {"enabled": enabled, "profile": profile}, "calls": []}, f)


def wgswitch_calls():
    with open(WGS) as f:
        return json.load(f)["calls"]


def helper(*args, stdin=""):
    p = subprocess.run([sys.executable, "-I", HELPER, *args], input=stdin, capture_output=True,
                       text=True, env=ENV, timeout=60)
    try:
        out = json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {"raw": p.stdout, "stderr": p.stderr}
    return p.returncode, out, p.stdout + p.stderr


def provider(*args):
    p = subprocess.run(["sh", PROVIDER, *args], capture_output=True, text=True, env=ENV, timeout=20)
    return p.returncode, p.stdout, p.stderr


def fresh():
    global P
    shutil.rmtree(ETC, ignore_errors=True)
    shutil.rmtree(RUN, ignore_errors=True)
    P.__init__()
    uci()
    wgswitch()


PASS = FAIL = 0
CUR = ""


def t(name):
    global CUR
    CUR = name


def check(cond, what, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL [{CUR}] {what}")
        if VERBOSE and detail:
            print("   ", str(detail)[:2000].replace("\n", "\n    "))


def files_under(path):
    for d, _, fs in os.walk(path):
        for f in fs:
            yield os.path.join(d, f)


def no_secret_anywhere(secret, what):
    leaks = [p for p in files_under(TMP) if p != UCI and secret.encode() in open(p, "rb").read()]
    check(not leaks, f"{what} must not be written to any file", leaks)


# ---------------------------------------------------------------- tests

t("login: wrong password, then right one; password never stored")
fresh()
rc, out, raw = helper("login", USER, stdin="wrong password\n")
check(rc == 1 and "wrong username or password" in out.get("error", ""), "wrong password refused", raw)
rc, out, raw = helper("login", USER, stdin=PASSWORD + "\n")
check(rc == 0 and out == {"ok": True}, "login ok", raw)
check(stat.S_IMODE(os.stat(os.path.join(ETC, "session.json")).st_mode) == 0o600, "session.json is 0600")
check(stat.S_IMODE(os.stat(ETC).st_mode) == 0o700, "state dir is 0700")
no_secret_anywhere(PASSWORD, "the password")
check(all(PASSWORD not in json.dumps(c[2]) for c in P.calls), "the password never goes to the API")
rc, out, raw = helper("status")
check(out.get("signed_in") is True and out.get("username") == USER, "status: signed in", raw)

t("login: 2FA")
fresh(); P.twofa = True
rc, out, raw = helper("login", USER, stdin=PASSWORD + "\n")
check(out == {"need": "2fa"}, "asks for a 2FA code", raw)
rc, out, raw = helper("status")
check(out.get("pending_2fa") is True and out.get("signed_in") is False, "status: waiting for 2FA", raw)
rc, out, raw = helper("2fa", stdin="000000\n")
check(rc == 1 and "wasn't accepted" in out.get("error", ""), "wrong code refused", raw)
rc, out, raw = helper("2fa", stdin=TOTP + "\n")
check(rc == 0 and out == {"ok": True}, "right code accepted", raw)
check(helper("status")[1].get("signed_in") is True, "signed in after 2FA")

t("login: human verification, then retry with the token")
fresh(); P.want_hv = True
res = os.path.join(RUN, "login.json")
rc, out, raw = helper("login", USER, "--result", res, stdin=PASSWORD + "\n")
check(out.get("need") == "verification" and out.get("token") == "hv-token" and out.get("type") == "captcha"
      and out.get("url", "").startswith("https://"), "returns the verification page", raw)
check(json.load(open(res)) == out, "the result file matches stdout")
rc, out, raw = helper("login", USER, "--hv-token", "hv-token", "--hv-type", "captcha", stdin=PASSWORD + "\n")
check(rc == 0 and out == {"ok": True}, "login ok with the token", raw)

t("servers: grouped per machine, tier filter, index for the provider")
fresh(); helper("login", USER, stdin=PASSWORD + "\n")
rc, out, raw = helper("servers")
check(rc == 0, "servers ok", raw)
listing = json.load(open(os.path.join(RUN, "servers.json")))
ids = {m["id"]: m for m in listing["machines"]}
check(set(ids) == {"CH-2", "IS-CH-1", "NL-FREE-7", "DE-5"}, "one entry per (entry IP, key)", sorted(ids))
ch = ids.get("CH-2", {})
check(ch.get("names") == "CH#10 2" and ch.get("load") == 35 and ch.get("load_range") == [30, 40]
      and ch.get("score") == 1.35 and ch.get("score_range") == [1.2, 1.5]
      and ch.get("features") == 4 | 16, "machine merges its logical servers (P2P, IPv6)", ch)
check(ids.get("IS-CH-1", {}).get("features", 0) & 1 and ids["IS-CH-1"].get("entry_country") == "IS",
      "Secure Core keeps its entry country (same key as CH-2, different endpoint)")
check(ids.get("DE-5", {}).get("online") is False, "offline machine marked")
index = open(os.path.join(ETC, "servers.tsv")).read().splitlines()
check(len(index) == 4 and all(len(r.split("\t")) == 3 for r in index), "index: id, entry IP, key", index)
nz = [c[3].get("x-pm-netzone") for c in P.calls if c[1] == "/vpn/v1/logicals"]
check(nz == ["203.0.113.0"], "netzone sent as the /24", nz)
check("ovpn-pass" not in open(os.path.join(RUN, "servers.json")).read(), "OpenVPN credentials not kept")
P.max_tier = 0
helper("servers")
free = {m["id"] for m in json.load(open(os.path.join(RUN, "servers.json")))["machines"]}
check(free == {"NL-FREE-7"}, "free plan: free servers only", free)

t("apply: key + certificate; up to date; settings change rotates the key")
fresh(); helper("login", USER, stdin=PASSWORD + "\n"); helper("servers")
rc, out, raw = helper("apply")
check(rc == 0 and out.get("message") == "key created", "first apply creates the key", raw)
for f in ("key.pem", "wg.key", "cert.json"):
    check(stat.S_IMODE(os.stat(os.path.join(ETC, f)).st_mode) == 0o600, f"{f} is 0600")
body = next(iter(P.certs.values()))
check(body["Mode"] == "persistent" and body["Features"] == {"NetShieldLevel": 0, "RandomNAT": True,
      "PortForwarding": False, "SplitTCP": True} and "Renew" not in body, "certificate request", body)
first_pem = body["ClientPublicKey"]
rc, out, raw = helper("apply")
check(out.get("message") == "up to date" and len(P.certs) == 1, "nothing to do the second time", raw)
uci(netshield="2", moderate_nat="1")
wgswitch(enabled=True, profile="protonvpn.CH-2")
rc, out, raw = helper("apply")
check(rc == 0 and out.get("message") == "new key in use", "settings change: new key", raw)
check(len(P.certs) == 2 and P.revoked == [first_pem], "old key revoked after the switch", P.revoked)
new = [b for k, b in P.certs.items() if k != first_pem][0]
check(new["Features"] == {"NetShieldLevel": 2, "RandomNAT": False, "PortForwarding": False, "SplitTCP": True}
      and "Renew" not in new, "new certificate carries the new settings", new)
check(["reconnect"] in wgswitch_calls(), "wgswitch reconnects with the new key", wgswitch_calls())
st = helper("status")[1]
check(st["certificate"]["matches_settings"] is True, "status: certificate matches", st)

t("apply: refusals and limits")
uci(moderate_nat="1", nat_pmp="1")
rc, out, raw = helper("apply")
check(rc == 1 and "can't be on together" in out.get("error", ""), "Moderate NAT + NAT-PMP refused", raw)
uci(netshield="1"); P.rate_limited = True
rc, out, raw = helper("apply")
check(rc == 1 and "rate-limiting" in out.get("error", ""), "rate limit explained", raw)

t("apply: renewal in place when the refresh time has passed")
P.rate_limited = False; uci()
fresh(); helper("login", USER, stdin=PASSWORD + "\n"); helper("apply")
cert = json.load(open(os.path.join(ETC, "cert.json")))
cert["refresh"] = int(time.time()) - 1
json.dump(cert, open(os.path.join(ETC, "cert.json"), "w"))
pem_before = open(os.path.join(ETC, "key.pem")).read()
rc, out, raw = helper("apply")
check(out.get("message") == "certificate renewed", "renewed", raw)
check(open(os.path.join(ETC, "key.pem")).read() == pem_before, "same key kept")
check(list(P.certs.values())[-1].get("Renew") is True, "Renew sent")

t("session: an expired access token is refreshed and the new refresh token kept")
ref_before = json.load(open(os.path.join(ETC, "session.json")))["RefreshToken"]
P.expire_access = True
rc, out, raw = helper("servers")
check(rc == 0, "call succeeds after refresh", raw)
check(json.load(open(os.path.join(ETC, "session.json")))["RefreshToken"] != ref_before, "rotated refresh token saved")

t("provider: lists starred servers that exist, renders the template")
fresh(); helper("login", USER, stdin=PASSWORD + "\n"); helper("servers")
rc, so, se = provider("render", "CH-2", os.path.join(TMP, "x.conf"))
check(rc == 1 and "no Proton VPN key" in se, "no key yet: explained", se)
helper("apply")
uci(favourite=["CH-2", "GONE-1", "NL-FREE-7"])
rc, so, se = provider("list")
check(so.split() == ["CH-2", "NL-FREE-7"], "list: starred and existing only", so)
out_conf = os.path.join(TMP, "render.conf")
open(out_conf, "w").close(); os.chmod(out_conf, 0o600)
rc, so, se = provider("render", "IS-CH-1", out_conf)
conf = open(out_conf).read()
wg = open(os.path.join(ETC, "wg.key")).read().strip()
srv = P.logicals[2]["Servers"][0]
check(rc == 0 and f"PrivateKey = {wg}\n" in conf and f"PublicKey = {srv['X25519PublicKey']}\n" in conf
      and "Endpoint = 10.9.1.1:51820\n" in conf and "AllowedIPs = 0.0.0.0/0, ::/0\n" in conf
      and "Address = 10.2.0.2/32\n" in conf, "rendered config", conf)
check(wg not in so + se, "the key never reaches stdout or stderr")
check(stat.S_IMODE(os.stat(out_conf).st_mode) == 0o600, "render keeps the file 0600")
rc, so, se = provider("render", "NOPE-1", out_conf)
check(rc == 1 and "unknown Proton server" in se, "unknown id explained", se)
# the derived WireGuard key matches the Ed25519 key Proton registered
from nacl.bindings import crypto_sign_ed25519_pk_to_curve25519  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
ed = serialization.load_pem_private_key(open(os.path.join(ETC, "key.pem"), "rb").read(), password=None)
edpub = ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
check(X25519PrivateKey.from_private_bytes(base64.b64decode(wg)).public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw) == crypto_sign_ed25519_pk_to_curve25519(edpub),
    "wg.key is the X25519 half of the registered key")

t("reset: revokes, deletes the key, signs out")
rc, out, raw = helper("reset")
check(rc == 0 and len(P.revoked) == 1, "certificate revoked", raw)
check(not any(os.path.exists(os.path.join(ETC, f)) for f in ("key.pem", "wg.key", "cert.json", "session.json")),
      "key, certificate and session gone")

t("modulus: gpgv that verifies but prints nothing (OpenWrt 25.12's gpgv2)")
fresh()
SILENT = os.path.join(TMP, "silent-gpgv")
os.makedirs(SILENT)
with open(os.path.join(SILENT, "gpgv"), "w") as f:
    f.write(f"#!/bin/sh\nexec {shutil.which('gpgv')} \"$@\" >/dev/null\n")
os.chmod(os.path.join(SILENT, "gpgv"), 0o755)
_path = ENV["PATH"]
ENV["PATH"] = f"{SILENT}:{_path}"
rc, out, raw = helper("login", USER, stdin=PASSWORD + "\n")
ENV["PATH"] = _path
check(rc == 0 and out == {"ok": True}, "signs in with the signed text taken from the message", raw)

t("modulus: only a single, plain cleartext-signed message is accepted")
good = SIGNED["SignedModulus"]
check(pv.cleartext_body(good).strip() == good.split("\n\n", 1)[1].split("\n-----BEGIN PGP SIGNATURE")[0].strip(),
      "body extracted")
check(pv.cleartext_body(good.replace("\n", "\r\n")) == pv.cleartext_body(good), "CRLF tolerated")
check(pv.cleartext_body("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n- -dash\n-----BEGIN PGP SIGNATURE-----\nx\n")
      == "-dash", "dash-escaping undone")
for bad, why in ((good + "\n" + good, "two messages"), ("junk\n" + good, "text before the message"),
                 (good.replace("Hash: SHA256", "Comment: x"), "a header other than Hash")):
    try:
        pv.cleartext_body(bad)
        check(False, f"refused: {why}")
    except pv.Error:
        check(True, f"refused: {why}")

t("unexpected failure: reported to LuCI and the log, no traceback lost")
fresh(); P.drop_modulus = True
res = os.path.join(TMP, "result.json")
rc, out, raw = helper("login", USER, "--result", res, stdin=PASSWORD + "\n")
got = json.load(open(res)) if os.path.exists(res) else {}
check(rc == 1 and got.get("error", "").startswith("internal error: KeyError in cmd_login()"),
      "result file says what failed", (got, raw))
check("Traceback" not in raw, "no raw traceback", raw)
no_secret_anywhere(PASSWORD, "the password")

t("servers: country filter - selected countries plus starred servers, rebuilt without Proton")
fresh(); helper("login", USER, stdin=PASSWORD + "\n")
uci(country=["CH"], favourite=["NL-FREE-7"])
rc, out, raw = helper("servers")
view = json.load(open(os.path.join(RUN, "servers.json")))
check(rc == 0 and sorted(m["id"] for m in view["machines"]) == ["CH-2", "IS-CH-1", "NL-FREE-7"],
      "CH (Secure Core included) and the starred NL server", [m["id"] for m in view["machines"]])
check(view["countries"] == {"CH": 2, "NL": 1, "DE": 1} and view["total"] == 4 and view["selected"] == ["CH"],
      "every country counted for the picker", view.get("countries"))
rc, out, raw = helper("status")
check(out.get("servers", {}).get("machines") == 4 and out["servers"].get("shown") == 3, "status: total and shown", out)
calls = len(P.calls)
uci(country=["DE", "NL"])
rc, out, raw = helper("servers", "--cached")
view = json.load(open(os.path.join(RUN, "servers.json")))
check(rc == 0 and out == {"ok": True, "shown": 2, "total": 4}
      and sorted(m["id"] for m in view["machines"]) == ["DE-5", "NL-FREE-7"], "--cached applies a new selection", raw)
check(len(P.calls) == calls, "--cached doesn't ask Proton")
uci()
helper("servers", "--cached")
check(len(json.load(open(os.path.join(RUN, "servers.json")))["machines"]) == 4, "nothing selected: all countries")
os.remove(os.path.join(RUN, "all.json"))
rc, out, raw = helper("servers", "--cached")
check(rc == 0 and len(P.calls) > calls, "--cached without a download fetches the list", raw)

t("server list: a real-sized list fits one ubus message with room to grow")
# Live numbers (doc/PROTON_API.md): 18,836 logical servers on 1,468 machines.
# LuCI gets the file in one ubus reply, capped at 1 MiB; keep it under half.
cities = ["Sydney", "Melbourne", "Los Angeles", "New York City", "Frankfurt am Main", "Sao Paulo"]
logicals = []
for i in range(18836):
    mach, cc = i % 1468, ["AU", "US", "DE", "BR", "GB", "JP"][i % 1468 % 6]
    logicals.append({"Name": f"{cc}-{['NSW', 'CA', 'FREE', 'TX'][i % 4]}#{1000 + i}", "EntryCountry": cc,
                     "ExitCountry": cc, "City": cities[mach % 6], "State": "New South Wales", "Tier": 2,
                     "Features": 31, "Status": 1, "Load": 20 + i % 80, "Score": 1 + (i % 97) / 7,
                     "Servers": [{"EntryIP": f"10.{mach // 250}.{mach % 250}.1", "X25519PublicKey": f"k{mach}"}]})
check(pv.pack_names(["AU#200", "AU#201", "AU#262", "IS-CH#1", "US-FREE#7", "US-FREE#8"])
      == "AU#200 201 262 IS-CH#1 US-FREE#7 8", "names packed")
check(pv.pack_names(["X", "AU#1a", "AU#2"]) == "X AU#1a 2", "odd names kept whole")
one = {"names": ["A#1", "A#2"], "features": 0, "online": True, "id": "A-1", "exit_country": "AU",
       "entry_country": "AU", "city": "Sydney", "state": ""}
r = pv.make_listing("p", 2, [dict(one, loads=[50, 50], scores=[2.991, 2.999])])["machines"][0]
check(r["load"] == 50 and "load_range" not in r and r["score"] == 3.0 and "score_range" not in r,
      "no range when names agree (score within 0.01)", r)
r = pv.make_listing("p", 2, [dict(one, loads=[15, 82], scores=[1.0, 1.5])])["machines"][0]
check(r["load"] == 48 and r["load_range"] == [15, 82] and r["score"] == 1.25 and r["score_range"] == [1.0, 1.5],
      "average plus range when they differ", r)
size = len(pv.listing_json(pv.make_listing("Proton VPN Plus", 2, pv.build_machines(logicals, 2))))
check(size < 512 * 1024, f"list is {size // 1024} KiB (limit 1024)", size)
if VERBOSE:
    print(f"    real-sized server list: {size // 1024} KiB")

t("client identity: every call presents the Linux client's version")
check(all(c[3].get("x-pm-appversion", "").startswith("linux-vpn-gui@") for c in P.calls), "appversion header")

# ---------------------------------------------------------------- tools/protonvpn-trial.sh
# Its own stand-ins for apk, wget, sysupgrade, wgswitch, protonvpn and the
# diagnostics commands, all sharing one JSON "router".

TRIAL = os.path.join(ROOT, "tools/protonvpn-trial.sh")
TBIN, TDIR, TETC = (os.path.join(TMP, d) for d in ("tbin", "trial", "tetc"))
ROUTER = os.path.join(TMP, "router.json")
os.makedirs(TBIN)
TSHIM = f"""#!/usr/bin/env python3
import json, os, re, sys
cmd, a = os.path.basename(sys.argv[0]), sys.argv[1:]
d = json.load(open("{ROUTER}"))
d["calls"].append([cmd] + a)
pk = d["packages"]
if cmd == "apk" and a[:2] == ["list", "--installed"]:
    for n in (a[2:] or sorted(pk)):
        if n in pk: print(f"{{n}}-{{pk[n]}} noarch {{{{{{n}}}}}} (GPL-2.0) [installed]")
elif cmd == "apk" and a[0] == "del":
    for n in a[1:]: pk.pop(n, None)
elif cmd == "apk" and a[0] == "add":
    for f in a[1:]:
        if f.startswith("-"): continue
        if f.endswith(".apk"):
            if not os.path.exists(f): sys.exit(1)
            n, v = re.match(r"(.+?)-(\\d.*)\\.apk$", os.path.basename(f)).groups()
        elif f in d["feed"]: n, v = f, d["feed"][f]
        else: sys.exit(1)
        pk[n] = v
elif cmd == "apk" and a[0] == "upgrade":
    for n in a[1:]:
        if n in pk and n in d["feed"]: pk[n] = d["feed"][n]
elif cmd == "df":
    print("Filesystem 1024-blocks Used Available Capacity Mounted on")
    print(f"/dev/root 999999 0 {{d['free']}} 0% /")
elif cmd == "wget":
    if d.get("offline") or ("openwrt-protonvpn/" in a[-1] and not d["released"]): sys.exit(8)
    d["fetched"].append(a[-1]); open(a[a.index("-O") + 1], "w").write("apk")
elif cmd == "sysupgrade":
    open(a[-1], "w").write("backup")
elif cmd == "wgswitch":
    st = d["wgs"]
    if a == ["status", "--json"]: print(json.dumps(st))
    elif a[0] == "status": print(f"Profile: {{st['profile']}}")
    elif a[0] == "disconnect": st.update(enabled=False)
    elif a[0] == "connect": st.update(enabled=True, profile=a[1])
elif cmd == "protonvpn" and a == ["status"]:
    print(json.dumps({{"signed_in": True, "username": d["user"]}}))
elif cmd == "logread":
    print(f"daemon.info protonvpn: signed in to Proton as {{d['user']}}")  # early builds logged it
    print(f'daemon.info x: "username": "{{d["user"]}}"')
    print(f"daemon.info wgswitch: peer {{d['key']}} at 2001:db8:1234::42")
elif cmd == "wg":
    print(f"peer: {{d['key']}}")
json.dump(d, open("{ROUTER}", "w"))
"""
for n in ("apk", "wget", "sysupgrade", "wgswitch", "protonvpn", "logread", "wg", "ip", "df"):
    with open(os.path.join(TBIN, n), "w") as f:
        f.write(TSHIM)
    os.chmod(os.path.join(TBIN, n), 0o755)
TENV = dict(os.environ, PATH=f"{TBIN}:{os.environ['PATH']}", TRIAL_DIR=TDIR, TRIAL_ETC=TETC,
            TRIAL_RELEASES="https://example.invalid/releases", TRIAL_PAGES="https://pages.invalid")
TSRC = os.path.join(TMP, "src")
TKEY = wgkey()


def router(**over):
    shutil.rmtree(TDIR, ignore_errors=True)
    shutil.rmtree(TETC, ignore_errors=True)
    shutil.rmtree(TSRC, ignore_errors=True)
    os.makedirs(os.path.join(TETC, "protonvpn"))
    os.makedirs(TSRC)
    d = {"packages": {"wgswitch": "0.1.4-r1", "luci-app-wgswitch": "0.1.4-r1"},
         "feed": {"wgswitch": "0.2.0-r1", "luci-app-wgswitch": "0.2.0-r1",
                  "protonvpn": "0.1.0-r1", "luci-app-protonvpn": "0.1.0-r1"},
         "free": 80000, "released": False,
         "wgs": {"enabled": True, "profile": "AU-45"}, "calls": [], "fetched": [],
         "user": "someone@example.com", "key": TKEY}
    d.update(over)
    json.dump(d, open(ROUTER, "w"))


def rstate():
    return json.load(open(ROUTER))


def trial(*args):
    # TRIAL_SH="busybox ash" runs it the way the router does
    p = subprocess.run([*os.environ.get("TRIAL_SH", "sh").split(), TRIAL, *args], capture_output=True, text=True,
                       env=TENV, timeout=30)
    return p.returncode, p.stdout + p.stderr


def calls(*cmds):
    return [c for c in rstate()["calls"] if c[0] in cmds and c[1:] != ["status", "--json"]
            and c[1:3] != ["list", "--installed"]]


def try_proton(d):
    # what installing protonvpn and connecting to a Proton server does
    d["packages"].update({"wgswitch": "0.2.0-r1", "luci-app-wgswitch": "0.2.0-r1",
                          "protonvpn": "0.1.0-r1", "luci-app-protonvpn": "0.1.0-r1", "python3-light": "3.12"})
    d["wgs"] = {"enabled": True, "profile": "protonvpn.CH-1"}
    d["calls"] = []
    json.dump(d, open(ROUTER, "w"))


t("trial save: state, the installed wgswitch packages and a full backup")
router()
rc, out = trial("save")
check(rc == 0, "save ok", out)
state = open(os.path.join(TDIR, "state")).read()
check("wgswitch=0.1.4-r1\n" in state and "luci=0.1.4-r1\n" in state and "enabled=true\n" in state
      and "profile=AU-45\n" in state, "state recorded", state)
check(rstate()["fetched"] == ["https://example.invalid/releases/v0.1.4/wgswitch-0.1.4-r1.apk",
                              "https://example.invalid/releases/v0.1.4/luci-app-wgswitch-0.1.4-r1.apk"],
      "packages from the version's release", rstate()["fetched"])
check(os.path.exists(os.path.join(TDIR, "backup.tar.gz")), "full config backup")
check(stat.S_IMODE(os.stat(TDIR).st_mode) == 0o700, "trial dir is 0700")
rc, out = trial("save")
check(rc == 1 and "already saved" in out, "a second save doesn't overwrite the state to go back to", out)
router(packages={"wgswitch": "0.2.0-r1", "protonvpn": "0.1.0-r1"})
rc, out = trial("save")
check(rc == 1 and "already installed" in out, "refuses once protonvpn is installed", out)
router(offline=True)
rc, out = trial("save")
check(rc == 1 and not os.path.exists(os.path.join(TDIR, "state")), "no state without the packages", out)

t("trial undo: off Proton first, protonvpn removed, wgswitch and profile restored, offline")
router()
trial("save")
d = rstate(); try_proton(d); d["offline"] = True; json.dump(d, open(ROUTER, "w"))
rc, out = trial("undo")
check(rc == 0, "undo ok", out)
seq = calls("wgswitch", "apk", "protonvpn")
check([c[:2] for c in seq if c[1] != "status" and c[1] != "list"]
      == [["wgswitch", "disconnect"], ["apk", "del"], ["apk", "add"], ["wgswitch", "connect"]],
      "disconnect, remove, reinstall, reconnect - in that order", seq)
r = rstate()
check(r["packages"] == {"wgswitch": "0.1.4-r1", "luci-app-wgswitch": "0.1.4-r1", "python3-light": "3.12"},
      "protonvpn removed, wgswitch back to 0.1.4", r["packages"])
check(r["wgs"] == {"enabled": True, "profile": "AU-45"}, "back on the saved profile", r["wgs"])
check(os.path.isdir(os.path.join(TETC, "protonvpn")), "sign-in kept, so a retry issues no certificate")
check(any(f.startswith("report-") for f in os.listdir(TDIR)), "a report is written before anything changes")

t("trial undo: VPN was off before, so it stays off")
router(wgs={"enabled": False, "profile": ""})
trial("save")
try_proton(rstate())
rc, out = trial("undo")
acts = [c[1] for c in calls("wgswitch") if c[1] not in ("status", "list")]
check(rc == 0 and rstate()["wgs"]["enabled"] is False and acts == ["disconnect"], "disconnected, no connect", acts)

t("trial undo without save: still gets off Proton and removes it")
router()
try_proton(rstate())
rc, out = trial("undo")
r = rstate()
check(rc == 0 and r["wgs"]["enabled"] is False and "protonvpn" not in r["packages"]
      and r["packages"]["wgswitch"] == "0.2.0-r1", "disconnected and removed, wgswitch untouched", out)

t("trial undo --purge: signs out before removing, deletes the state")
router()
trial("save")
try_proton(rstate())
rc, out = trial("undo", "--purge")
seq = [c[:2] for c in calls("protonvpn", "apk")]
check(rc == 0 and seq.index(["protonvpn", "reset"]) < seq.index(["apk", "del"]), "reset before apk del", seq)
check(not os.path.exists(os.path.join(TETC, "protonvpn")), "state dir removed")

t("trial report: no key, username or global IPv6")
router()
try_proton(rstate())
rc, out = trial("report")
rep = [os.path.join(TDIR, f) for f in os.listdir(TDIR) if f.startswith("report-")][0]
text = open(rep).read()
check(rc == 0 and "== wgswitch status" in text and "== log" in text, "report written", text)
check(TKEY not in text and "someone@example.com" not in text
      and '"username": "<user>"' in text and "2001:db8" not in text, "redacted", text)
check(stat.S_IMODE(os.stat(rep).st_mode) == 0o600, "report is 0600")

def src_apks(*names):
    for n in names:
        open(os.path.join(TSRC, n), "w").write("apk")


def trial_feeds():
    d = os.path.join(TETC, "apk/repositories.d")
    return sorted(os.listdir(d)) if os.path.isdir(d) else []


t("trial install: saves first, wgswitch from the feed, protonvpn from the .apk files here")
router()
src_apks("protonvpn-0.1.0-r1.apk", "luci-app-protonvpn-0.1.0-r1.apk")
rc, out = trial("install", TSRC)
r = rstate()
check(rc == 0 and os.path.exists(os.path.join(TDIR, "state")), "saved", out)
check("wgswitch=0.1.4-r1" in open(os.path.join(TDIR, "state")).read(), "the state from before the upgrade")
check(trial_feeds() == ["wgswitch.list"], "only the wgswitch feed added", trial_feeds())
check(open(os.path.join(TETC, "apk/repositories.d/wgswitch.list")).read().strip()
      == "https://pages.invalid/openwrt-wgswitch/packages.adb", "feed address")
check(r["packages"].get("wgswitch") == "0.2.0-r1" and r["packages"].get("protonvpn") == "0.1.0-r1"
      and r["packages"].get("luci-app-protonvpn") == "0.1.0-r1", "installed", r["packages"])
seq = [c[1] for c in calls("apk")]
check(seq == ["update", "upgrade", "add"], "update, upgrade wgswitch, add protonvpn", seq)
rc, out = trial("undo")
check(rstate()["packages"] == {"wgswitch": "0.1.4-r1", "luci-app-wgswitch": "0.1.4-r1"}, "undo after install",
      rstate()["packages"])

t("trial install: protonvpn not released and no .apk here - stops before changing anything")
router()
rc, out = trial("install", TSRC)
r = rstate()
check(rc == 1 and "feed\" artifact" in out, "explains where to get the packages", out)
check(r["packages"] == {"wgswitch": "0.1.4-r1", "luci-app-wgswitch": "0.1.4-r1"}
      and not [c for c in calls("apk") if c[1] != "list"], "no package changed", r["calls"])

t("trial install: everything from the feeds once released")
router(released=True)
rc, out = trial("install", TSRC)
r = rstate()
check(rc == 0 and trial_feeds() == ["protonvpn.list", "wgswitch.list"]
      and r["packages"].get("protonvpn") == "0.1.0-r1" and r["packages"].get("wgswitch") == "0.2.0-r1",
      "both feeds, both packages", out)
check(os.path.exists(os.path.join(TETC, "apk/keys/protonvpn.pem")), "feed key installed")
rc, out = trial("install", TSRC)
check(trial_feeds() == ["protonvpn.list", "wgswitch.list"], "feeds not added twice")

t("trial install --offline: nothing downloaded, packages from here only")
router()
src_apks("wgswitch-0.1.4-r1.apk", "wgswitch-0.2.0-r1.apk", "luci-app-wgswitch-0.2.0-r1.apk",
         "protonvpn-0.1.0-r1.apk", "luci-app-protonvpn-0.1.0-r1.apk")
rc, out = trial("install", "--offline", TSRC)
r = rstate()
check(rc == 0 and not r["fetched"] and not [c for c in calls("apk") if c[1] in ("update", "upgrade")]
      and not trial_feeds(), "no download, no feed, no apk update", r["calls"])
check(r["packages"] == {"wgswitch": "0.2.0-r1", "luci-app-wgswitch": "0.2.0-r1",
                        "protonvpn": "0.1.0-r1", "luci-app-protonvpn": "0.1.0-r1"}, "newest .apk per package",
      r["packages"])
check(os.path.exists(os.path.join(TDIR, "apk/wgswitch-0.1.4-r1.apk")) and "luci-app-wgswitch-0.1.4-r1" in out,
      "saved the old wgswitch from here, warned about the missing LuCI one", out)
rc, out = trial("undo")
check(rstate()["packages"].get("wgswitch") == "0.1.4-r1", "undo puts wgswitch back", out)
router()
rc, out = trial("install", "--offline", TSRC)
check(rc == 1 and "needs protonvpn-" in out, "--offline without protonvpn .apk refused", out)

t("trial install: not enough space - stops before saving or changing anything")
router(free=1000)
src_apks("protonvpn-0.1.0-r1.apk")
rc, out = trial("install", TSRC)
check(rc == 1 and "KB free" in out and not os.path.exists(os.path.join(TDIR, "state"))
      and not rstate()["fetched"], "refused up front", out)

server.shutdown()
shutil.rmtree(TMP, ignore_errors=True)
print(f"\npassed: {PASS}  failed: {FAIL}")
sys.exit(1 if FAIL else 0)
