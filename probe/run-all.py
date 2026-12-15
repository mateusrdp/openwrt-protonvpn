#!/usr/bin/env python3
"""Run every openwrt-protonvpn API test in one go; write a sanitised report.

    ./run-all.py [dashboard.conf ...] [--out FILE] [--no-tunnel] [--keep-session]

Interactive only at the start: username, password, 2FA code and, if Proton
asks, a CAPTCHA link. Everything after that runs unattended. Tunnel tests
need wireguard-tools and `sudo` (asked once). They run inside a throwaway
network namespace, so this machine's own traffic and routes are untouched.

The report keeps results, counts and response *structure* only. A final pass
replaces every secret seen during the run (username, your IP, tokens, keys,
serials) wherever it appears, and drops anything shaped like an email address.
Check it anyway before sending: search it for your username and your IP.
"""

import argparse
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("probe", os.path.join(HERE, "proton-probe.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

VERSION = "2026-12-15.6"   # printed and reported, so a stale copy is obvious
DEVICE_NAME = "openwrt-protonvpn-test"
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"  # IP literal: works with no DNS in the namespace

secrets_seen = set()   # every sensitive string, scrubbed from the report at the end
server_lists = {}      # raw logicals per API version; used by later tests, never reported
user_ip = None         # this machine's public IPv4 as Proton sees it (never reported)
report = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": []}


def secret(*values):
    for v in values:
        if isinstance(v, str) and len(v) >= 4:
            secrets_seen.add(v)
    return values[0] if values else None


def run_test(name, fn, *args):
    """Run one test, record its result or the error, never abort the run."""
    print(f"-- {name} ... ", end="", flush=True)
    t0 = time.monotonic()
    entry = {"test": name}
    try:
        entry["result"] = fn(*args)
        entry["ok"] = True
    except probe.ApiError as e:
        entry.update(ok=False, http=e.status, code=e.code, error=e.body.get("Error"),
                     details=probe.shape(e.body.get("Details") or {}))
    except Exception as e:  # recorded, not hidden: the report is the point
        entry.update(ok=False, error=f"{type(e).__name__}: {e}")
    entry["ms"] = round((time.monotonic() - t0) * 1000)
    print("ok" if entry["ok"] else f"FAILED ({entry.get('code') or entry['error']})")
    report["tests"].append(entry)
    return entry.get("result") if entry["ok"] else None


# ---------------------------------------------------------------- API tests

def t_login(username):
    probe.cmd_login(argparse.Namespace(username=username))
    s = probe.Session()
    secret(s.uid, s.access, s.refresh_token)
    return {"scopes": s.scopes}


def t_refresh():
    s = probe.Session()
    old = s.access
    s.refresh()
    secret(s.access, s.refresh_token)
    return {"new_access_token": s.access != old, "scopes": s.scopes}


def t_account(s):
    v = s.call("GET", "/vpn/v2").get("VPN", {})
    secret(v.get("Name"), v.get("Password"))
    loc = s.call("GET", "/vpn/v1/location")
    global user_ip
    user_ip = secret(loc.get("IP", ""))
    return {"plan": v.get("PlanName"), "plan_title": v.get("PlanTitle"),
            "max_tier": v.get("MaxTier"), "max_connect": v.get("MaxConnect"),
            "status": v.get("Status"), "groups": v.get("Groups"),
            "location_fields": sorted(loc)}


def summarise_logicals(data, max_tier):
    servers = data["LogicalServers"]
    keys_l, keys_p = {}, {}
    by_phys, feature_counts, tiers = {}, {}, {}
    labelled = 0
    for srv in servers:
        for k in srv:
            keys_l[k] = keys_l.get(k, 0) + 1
        tiers[srv.get("Tier")] = tiers.get(srv.get("Tier"), 0) + 1
        for f in probe.features_of(srv.get("Features", 0)):
            feature_counts[f] = feature_counts.get(f, 0) + 1
        for ph in srv.get("Servers", []):
            for k in ph:
                keys_p[k] = keys_p.get(k, 0) + 1
            labelled += bool(ph.get("Label"))
            by_phys.setdefault((ph.get("EntryIP"), ph.get("X25519PublicKey")), set()).add(srv["Name"])
    shared = [len(v) for v in by_phys.values() if len(v) > 1]
    # How labels and exit IPs vary between logicals sharing one machine.
    exits = {}
    for srv in servers:
        for ph in srv.get("Servers", []):
            m = exits.setdefault((ph.get("EntryIP"), ph.get("X25519PublicKey")),
                                 {"labels": set(), "exit_ips": set(), "sc": False})
            m["labels"].add(ph.get("Label") or "")
            m["exit_ips"].add(ph.get("ExitIP"))
            m["sc"] |= bool(srv.get("Features", 0) & 1)
    multi = [m for m in exits.values() if len(m["labels"]) > 1]
    machine_stats = {
        "machines_with_several_labels": len(multi),
        "of_those_with_distinct_exit_ips": sum(len(m["exit_ips"]) > 1 for m in multi),
        "labelled_entries_exit_equals_entry": sum(
            1 for srv in servers for ph in srv.get("Servers", [])
            if ph.get("Label") and ph.get("ExitIP") == ph.get("EntryIP")),
        "unlabelled_entries_non_secure_core": sum(
            1 for srv in servers if not srv.get("Features", 0) & 1
            for ph in srv.get("Servers", []) if not ph.get("Label")),
        "example_machine": next(({"labels": sorted(m["labels"])[:6],
                                  "exit_ips": sorted(m["exit_ips"])[:6]} for m in multi), None),
    }
    sample = next((s for s in servers if s.get("Tier", 9) <= max_tier), servers[0] if servers else {})
    return {
        "logical_servers": len(servers),
        "countries": len({s.get("ExitCountry") for s in servers}),
        "usable_on_plan": sum(s.get("Tier", 9) <= max_tier for s in servers),
        "tiers": {str(k): v for k, v in sorted(tiers.items(), key=lambda x: str(x[0]))},
        "features": feature_counts,
        "logical_fields_present": keys_l,     # field -> how many servers carry it
        "physical_fields_present": keys_p,
        "physical_with_label": labelled,
        "physical_machines": len(by_phys),
        "machines_shared_by_several_logicals": len(shared),
        "max_logicals_on_one_machine": max(shared, default=1),
        "machines": machine_stats,
        "has_status_id": "StatusID" in data,
        "top_level_fields": sorted(data),
        "sample_server": sample,              # public data: one server, as returned
    }


def t_servers(s, version, max_tier):
    data = server_lists[version] = probe.fetch_logicals(s, version)
    out = summarise_logicals(data, max_tier)
    if version == "v2" and data.get("StatusID"):
        blob = s.call("GET", f"/vpn/v2/status/{data['StatusID']}/binary", binary=True)
        out["status_file_bytes"] = len(blob)
        out["status_file_head_hex"] = blob[:16].hex()
    return out


# ---------------------------------------------------------------- certificates

def key_material(key):
    priv, pub, x_pub = probe.wg_keys(key)
    pem = probe.ed_public_pem(key)
    secret(priv, pub, pem, *[ln for ln in pem.splitlines() if "-----" not in ln])
    return priv, base64.b64encode(hashlib.sha512(x_pub).digest()).decode()


CERT_GAP = 13     # seconds between certificate requests: ~5/min stays under code 2028
last_cert = -CERT_GAP


def t_cert(s, key, features, renew=True):
    _, expected_fp = key_material(key)
    body = {"ClientPublicKey": probe.ed_public_pem(key), "Mode": "persistent",
            "DeviceName": DEVICE_NAME, "Duration": f"{24 * 60} min", "Features": features}
    if renew:
        body["Renew"] = True
    global last_cert
    wait = last_cert + CERT_GAP - time.monotonic()
    if wait > 0:
        print(f"(pacing {wait:.0f} s) ", end="", flush=True)
        time.sleep(wait)
    last_cert = time.monotonic()
    try:
        r = s.call("POST", "/vpn/v1/certificate", body)
    except probe.ApiError as e:
        if e.code != 2028:
            raise
        # "Too many certificates generated": observed after 5 in ~7 s. Wait out
        # the window once, so later tests still run.
        print("(rate-limited, waiting 70 s) ", end="", flush=True)
        time.sleep(70)
        r = s.call("POST", "/vpn/v1/certificate", body)
    secret(r.get("SerialNumber"), r.get("ClientKeyFingerprint"), r.get("ClientKey"),
           r.get("Certificate"))
    return {"requested": features, "renew": renew,
            "fields": sorted(r), "mode": r.get("Mode"),
            "lifetime_h": round((r.get("ExpirationTime", 0) - time.time()) / 3600, 1),
            "refresh_in_h": round((r.get("RefreshTime", 0) - time.time()) / 3600, 1),
            "server_public_key_mode": r.get("ServerPublicKeyMode"),
            "fingerprint_matches_wg_key": r.get("ClientKeyFingerprint") == expected_fp,
            "serial_sha256": hashlib.sha256(str(r.get("SerialNumber")).encode()).hexdigest()[:12]}


def t_cert_list(s):
    certs = s.call("GET", "/vpn/v1/certificate/all?Mode=persistent&Limit=100").get("Certificates", [])
    ours = [c for c in certs if c.get("DeviceName") == DEVICE_NAME]
    for c in certs:
        secret(c.get("SerialNumber"), c.get("ClientKey"), c.get("ClientKeyFingerprint"))
    return {"persistent_total": len(certs), "ours": len(ours),
            "ours_features": [c.get("Features") for c in ours],
            "ours_serial_sha256": [hashlib.sha256(str(c.get("SerialNumber")).encode())
                                   .hexdigest()[:12] for c in ours],
            "fields": sorted(certs[0]) if certs else []}


def t_revoke(s, key):
    r = s.call("DELETE", "/vpn/v1/certificate", {"ClientPublicKey": probe.ed_public_pem(key)})
    return {"count": r.get("Count")}


# ---------------------------------------------------------------- tunnels

def behind_proton(data):
    """Whether this machine's public IP is itself a Proton server IP."""
    return any(user_ip in (p.get("EntryIP"), p.get("ExitIP"))
               for x in data["LogicalServers"] for p in x.get("Servers", []))


def pick_servers(data, max_tier):
    """Online servers the plan allows: two siblings sharing one machine with
    different Bouncing labels and exit IPs, one unlabelled server and one
    Secure Core. Best-scored first, like Proton's apps."""
    def usable(srv):
        return srv.get("Tier", 9) <= max_tier and srv.get("Status", 1) == 1 and \
            any(p.get("Status", 1) == 1 and p.get("X25519PublicKey") for p in srv.get("Servers", []))
    # If this machine already exits via Proton, skip that physical machine:
    # handshakes to it from its own exit IP never completed.
    own = {(p.get("EntryIP"), p.get("X25519PublicKey")) for x in data["LogicalServers"]
           for p in x.get("Servers", []) if user_ip in (p.get("EntryIP"), p.get("ExitIP"))}
    pool = sorted((x for x in data["LogicalServers"] if usable(x) and not any(
        (p.get("EntryIP"), p.get("X25519PublicKey")) in own for p in x.get("Servers", []))),
        key=lambda x: x.get("Score", 1e9))
    plain = [x for x in pool if not x.get("Features", 0) & 1]
    machines = {}
    for srv in plain:
        p = online_phys(srv)
        if p.get("Label"):
            machines.setdefault((p["EntryIP"], p["X25519PublicKey"]), []).append(srv)
    siblings = []
    for group in machines.values():
        by_label = {}
        for srv in group:
            by_label.setdefault(online_phys(srv)["Label"], srv)
        if len(by_label) >= 2:
            siblings = list(by_label.values())[:2]
            break
    unlabelled = next((x for x in plain if not online_phys(x).get("Label")), None) or \
        next((x for x in plain if x not in siblings), None)
    sc = next((x for x in pool if x.get("Features", 0) & 1), None)
    return siblings, unlabelled, sc


def sudo(*cmd, check=True, timeout=30, input=None):
    p = subprocess.run(["sudo", "-n", *cmd], capture_output=True, text=True,
                       timeout=timeout, input=input)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd[:3])}: {p.stderr.strip() or p.returncode}")
    return p


KEY_DIRS = ("/run", "/etc/wireguard")   # tried in order; see wg_set_key
key_dir_used = None


def wg_set_key(dev, priv):
    """`wg` only reads keys from a path. On some systems a security profile
    (AppArmor/SELinux) limits which paths it may open, even as root: a user's
    /tmp file, /dev/stdin and root's own file in /run have all been refused.
    So root writes a 0600 file from stdin in each candidate directory in turn,
    hands it to wg and removes it; the first directory that works is kept."""
    global key_dir_used
    errors = []
    for d in ([key_dir_used] if key_dir_used else KEY_DIRS):
        p = sudo("sh", "-c", 'umask 077; mkdir -p "$2" && f=$(mktemp -p "$2" pvpn.XXXXXX) || exit 1; '
                             'trap \'rm -f "$f"\' EXIT; cat >"$f"; wg set "$1" private-key "$f"',
                 "sh", dev, d, input=priv + "\n", check=False)
        if p.returncode == 0:
            key_dir_used = d
            return d
        errors.append(f"{d}: {p.stderr.strip()}")
    denial = sudo("sh", "-c", "dmesg 2>/dev/null | grep -iE 'denied|avc' | grep -i wg | tail -n 2",
                  check=False).stdout.strip()
    raise RuntimeError("wg refused every key file: " + "; ".join(errors) +
                       (f" | kernel log: {denial}" if denial else ""))


def t_tunnel_plumbing():
    """Namespace + WireGuard setup with a throwaway key and no peer, before login."""
    ns, dev = f"pvpnchk{os.getpid()}", "wgpvpnchk"
    priv = base64.b64encode(os.urandom(32)).decode()
    try:
        sudo("ip", "netns", "add", ns)
        sudo("ip", "link", "add", dev, "type", "wireguard")
        used = wg_set_key(dev, priv)
        sudo("ip", "link", "set", dev, "netns", ns)
        sudo("ip", "-n", ns, "link", "set", dev, "up")
        return {"key_dir": used}
    finally:
        sudo("ip", "link", "del", dev, check=False)
        sudo("ip", "netns", "del", ns, check=False)


def online_phys(srv):
    return next(p for p in srv["Servers"] if p.get("Status", 1) == 1 and p.get("X25519PublicKey"))


@contextlib.contextmanager
def tunnel_ns(srv, priv):
    """A throwaway namespace whose only route is a WireGuard tunnel to srv.
    Yields (namespace, device, physical server); always cleaned up."""
    phys = online_phys(srv)
    ns, dev = f"pvpn{os.getpid()}", "wgpvpn"
    try:
        # Created in the main namespace, then moved: its UDP socket stays here
        # (uses this machine's internet), its traffic lives in the namespace.
        sudo("ip", "netns", "add", ns)
        sudo("ip", "link", "add", dev, "type", "wireguard")
        wg_set_key(dev, priv)
        sudo("wg", "set", dev, "peer", phys["X25519PublicKey"],
             "endpoint", f"{phys['EntryIP']}:51820", "allowed-ips", "0.0.0.0/0",
             "persistent-keepalive", "25")
        sudo("ip", "link", "set", dev, "netns", ns)
        sudo("ip", "-n", ns, "addr", "add", "10.2.0.2/32", "dev", dev)
        sudo("ip", "-n", ns, "link", "set", "lo", "up")
        # 1280 leaves room when this machine's own traffic is already in a VPN.
        sudo("ip", "-n", ns, "link", "set", dev, "mtu", "1280", "up")
        sudo("ip", "-n", ns, "route", "add", "default", "dev", dev)
        yield ns, dev, phys
    finally:
        sudo("ip", "link", "del", dev, check=False)  # only exists here if setup failed early
        sudo("ip", "netns", "del", ns, check=False)  # removes the moved interface with it


def in_ns(ns, code, timeout=20):
    """Run a Python snippet inside the namespace; returns the CompletedProcess."""
    return sudo("ip", "netns", "exec", ns, sys.executable, "-I", "-c", code,
                check=False, timeout=timeout)


def t_tunnel(srv, priv, expect_ok=True):
    with tunnel_ns(srv, priv) as (ns, dev, phys):
        t0 = time.monotonic()
        fetch = in_ns(ns, "import urllib.request;"
                          f"print(urllib.request.urlopen('{TRACE_URL}',timeout=12).read().decode())")
        ms = round((time.monotonic() - t0) * 1000)
        hs = sudo("ip", "netns", "exec", ns, "wg", "show", dev, "latest-handshakes", check=False)
    trace = dict(ln.split("=", 1) for ln in fetch.stdout.splitlines() if "=" in ln)
    handshake = hs.stdout.split()[-1] if hs.stdout.split() else "0"
    return {"server": srv["Name"], "city": srv.get("City"), "exit_country": srv.get("ExitCountry"),
            "entry_country": srv.get("EntryCountry"),
            "secure_core": bool(srv.get("Features", 0) & 1), "label": phys.get("Label") or None,
            "expect_traffic": expect_ok, "handshake": handshake != "0",
            "traffic": "ip" in trace, "first_request_ms": ms,
            "server_exit_ip": phys.get("ExitIP"), "seen_exit_ip": trace.get("ip"),
            "exit_ip_matches_server": trace.get("ip") == phys.get("ExitIP"),
            "exit_ip_is_another_logical": trace.get("ip") not in (None, phys.get("ExitIP")),
            "exit_country_seen": trace.get("loc"),
            "error": None if "ip" in trace else (fetch.stderr.strip().splitlines() or ["?"])[-1][:200]}


# ---------------------------------------------------------------- dashboard configs

def t_check_confs(paths, data):
    out = []
    for path in paths:
        peer = probe.parse_conf(path)
        same_key = [(srv, ph) for srv in data["LogicalServers"] for ph in srv.get("Servers", [])
                    if ph.get("X25519PublicKey") == peer.get("pub")]
        # A key can be shared by several machines (Secure Core entries reuse the
        # exit machine's key), so the endpoint is what pins the server down.
        hits = [(srv, ph) for srv, ph in same_key if ph.get("EntryIP") == peer.get("ip")]
        out.append({"file": os.path.basename(path), "found": bool(hits),
                    "servers": sorted({srv["Name"] for srv, _ in hits}),
                    "labels": sorted({ph.get("Label") or "-" for _, ph in hits}),
                    "same_key_other_endpoints": sorted({srv["Name"] for srv, ph in same_key
                                                        if (srv, ph) not in hits})})
    return out


# ---------------------------------------------------------------- report

def sanitise(text):
    for s in sorted(secrets_seen, key=len, reverse=True):
        text = text.replace(s, "<redacted>")
    # An email needs a letters-only TLD, so "linux-vpn-gui@7.0.0" survives.
    return re.sub(r"[\w.+-]+@[\w-]+(\.[\w-]+)*\.[A-Za-z]{2,}\b", "<email>", text)


def call_shapes(since):
    """One structural sample per distinct API call made during this run."""
    seen, out = set(), []
    for line in open(probe.LOG_FILE):
        e = json.loads(line)
        k = (e["method"], e["route"], e["status"], e["code"])
        if e["t"] >= since and k not in seen:
            seen.add(k)
            out.append(e)
    return out


def main():
    ap = argparse.ArgumentParser(description="Run all openwrt-protonvpn API tests.")
    ap.add_argument("confs", nargs="*", help="dashboard .conf files to compare (public lines only)")
    ap.add_argument("--out", default=f"protonvpn-test-{time.strftime('%Y%m%d-%H%M%S')}.json")
    ap.add_argument("--no-tunnel", action="store_true", help="skip the WireGuard tests")
    ap.add_argument("--keep-session", action="store_true", help="don't log out at the end")
    args = ap.parse_args()

    print(f"run-all {VERSION}")
    report["version"] = VERSION
    tunnels = not args.no_tunnel
    if tunnels and not (shutil.which("wg") and shutil.which("ip")):
        print("wg/ip not found (install wireguard-tools): tunnel tests skipped.")
        tunnels = False
    if tunnels and subprocess.run(["sudo", "-v"]).returncode != 0:
        print("No sudo: tunnel tests skipped.")
        tunnels = False

    if tunnels and run_test("tunnel_plumbing", t_tunnel_plumbing) is None:
        print("Tunnel setup fails on this machine (see the error above): tunnel tests skipped.")
        tunnels = False

    since = int(time.time())
    username = secret(input("Proton username: ").strip())
    report.update(appversion=probe.APP_VERSION, user_agent=probe.USER_AGENT, api=probe.API)

    # A fresh key per run, so creation is really tested and nothing is reused.
    probe.KEY_FILE = os.path.join(probe.STATE_DIR, "run-all-key.pem")
    if os.path.exists(probe.KEY_FILE):
        os.remove(probe.KEY_FILE)

    if run_test("login", t_login, username) is None:
        print("Login failed; nothing else can run.")
    else:
        run_test("refresh", t_refresh)
        s = probe.Session()
        acct = run_test("account", t_account, s) or {}
        tier = acct.get("max_tier") or 0
        run_test("servers_v1", t_servers, s, "v1", tier)
        run_test("servers_v2", t_servers, s, "v2", tier)
        data = server_lists.get("v1")
        if data:
            report["running_behind_proton_vpn"] = behind_proton(data)

        key = probe.load_or_create_key()
        priv, _ = key_material(key)
        # Proton allows about 5 certificates a minute (code 2028), so every
        # issue below is paced by t_cert. One setting changes at a time, each
        # followed by a tunnel on the same server, so a failure has one cause.
        defaults = {"NetShieldLevel": 0, "RandomNAT": True, "PortForwarding": False, "SplitTCP": True}
        if run_test("cert_create", t_cert, s, key, defaults, False):
            siblings, unlabelled, sc = pick_servers(data, tier) if (tunnels and data) else ([], None, None)
            if (siblings or unlabelled) and subprocess.run(["sudo", "-v"]).returncode != 0:
                siblings, unlabelled, sc = [], None, None   # re-arm sudo, or skip
            # 1. Defaults, no Bouncing: baseline for every server picked.
            for srv in siblings + [x for x in (unlabelled, sc) if x]:
                run_test(f"tunnel {srv['Name']} (defaults)", t_tunnel, srv, priv)
            # 2. Bouncing: does each sibling on one machine get its own exit IP?
            for srv in siblings:
                label = online_phys(srv)["Label"]
                if run_test(f"cert_bouncing {label}", t_cert, s, key, dict(defaults, Bouncing=label)):
                    run_test(f"tunnel {srv['Name']} (bouncing {label})", t_tunnel, srv, priv)
            # 3. Each option alone, no Bouncing, on one server.
            probe_srv = (siblings or [unlabelled])[0] if (siblings or unlabelled) else None
            variants = [("moderate_nat", {"RandomNAT": False}),
                        ("accelerator_off", {"SplitTCP": False}),
                        ("netshield_2", {"NetShieldLevel": 2}),
                        ("nat_pmp", {"PortForwarding": True})]
            for name, change in variants:
                if run_test(f"cert_{name}", t_cert, s, key, dict(defaults, **change)) and probe_srv:
                    run_test(f"tunnel {probe_srv['Name']} ({name})", t_tunnel, probe_srv, priv)
            # 4. Moderate NAT with Bouncing: Proton's agent calls this a conflict.
            if siblings:
                label = online_phys(siblings[0])["Label"]
                if run_test("cert_moderate_nat_bouncing", t_cert, s, key,
                            dict(defaults, RandomNAT=False, Bouncing=label)):
                    run_test(f"tunnel {siblings[0]['Name']} (moderate_nat + bouncing {label})",
                             t_tunnel, siblings[0], priv)
            run_test("cert_list", t_cert_list, s)
            run_test("cert_revoke", t_revoke, s, key)
            worked = [t["result"]["server"] for t in report["tests"]
                      if t["test"].startswith("tunnel ") and t["ok"] and t["result"].get("traffic")]
            target = next((x for x in siblings + [unlabelled, sc] if x and x["Name"] in worked), None)
            if target:
                # Revocation may take a moment to reach the servers.
                time.sleep(30)
                run_test("tunnel_after_revoke_30s", t_tunnel, target, priv, False)
        if args.confs and data:
            run_test("dashboard_confs", t_check_confs, args.confs, data)
        if not args.keep_session:
            run_test("logout", lambda: probe.cmd_logout(None))

    os.path.exists(probe.KEY_FILE) and os.remove(probe.KEY_FILE)
    report["api_calls"] = call_shapes(since)
    text = sanitise(json.dumps(report, indent=1, default=str))
    probe.write_private(args.out, text + "\n")
    failed = [t["test"] for t in report["tests"] if not t["ok"]]
    print(f"\nWrote {args.out}. {len(report['tests']) - len(failed)} passed, "
          f"{len(failed)} failed{': ' + ', '.join(failed) if failed else ''}.")
    for t in report["tests"]:
        r = t.get("result") or {}
        if t["test"].startswith("tunnel ") and t["ok"]:
            print(f"  {t['test']}: handshake={r['handshake']} traffic={r['traffic']} "
                  f"exit_ip_matches_server={r['exit_ip_matches_server']}")
    print("tunnel_after_revoke should show traffic=False: the certificate is gone by then.")


if __name__ == "__main__":
    main()
