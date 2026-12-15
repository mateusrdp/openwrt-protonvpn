#!/usr/bin/env python3
"""Does a settings change reach the servers, and how fast? Measured with NetShield.

    ./run-netshield.py [--out FILE]

NetShield is the one option a client can observe: at level 2, Proton's DNS
(10.2.0.1, inside the tunnel) blocks ad domains. So this answers the design
question run-timing.py left open: when the router's settings change, is
renewing the certificate for the same key enough, or does it need a new key?

  1  key 1, NetShield off: baseline answers for an ad domain and a normal one
  2  key 1 renewed with NetShield 2: query repeatedly until the ad domain is
     blocked, for up to 8 minutes
  3  key 2, created with NetShield 2: blocked straight away?
Both test certificates are revoked at the end. About 10 minutes, needs sudo.
Output is sanitised like run-all.py.
"""

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("runall", os.path.join(HERE, "run-all.py"))
ra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ra)
probe = ra.probe

VERSION = "2026-12-15.1"
OFF = {"NetShieldLevel": 0, "RandomNAT": True, "PortForwarding": False, "SplitTCP": True}
ON = dict(OFF, NetShieldLevel=2)
AD_DOMAIN, CONTROL_DOMAIN = "doubleclick.net", "proton.me"
SETTLE = 15   # new keys passed traffic within 10 s in run-timing; leave margin

# Runs inside the namespace: one A query to Proton's resolver, plus the exit IP.
# Raw DNS keeps it dependency-free; only rcode and A records are read.
PROBE_CODE = r'''
import json, socket, struct, urllib.request
def skip_name(r, i):
    while r[i] and r[i] & 0xC0 != 0xC0:
        i += r[i] + 1
    return i + (2 if r[i] else 1)
def query(name):
    q = struct.pack(">HHHHHH", 0x5157, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    try:
        s.sendto(q, ("10.2.0.1", 53)); r = s.recv(1500)
    except OSError as e:
        return {"error": str(e)}
    rcode, ancount = r[3] & 15, struct.unpack(">H", r[6:8])[0]
    i = len(q); ips = []
    for _ in range(ancount):
        i = skip_name(r, i)
        t, _, _, ln = struct.unpack(">HHIH", r[i:i + 10]); i += 10
        if t == 1 and ln == 4:
            ips.append(".".join(map(str, r[i:i + 4])))
        i += ln
    return {"rcode": rcode, "a": ips}
out = {n: query(n) for n in NAMES}
try:
    t = urllib.request.urlopen("https://1.1.1.1/cdn-cgi/trace", timeout=10).read().decode()
    out["exit_ip"] = dict(l.split("=", 1) for l in t.splitlines() if "=" in l).get("ip")
except OSError as e:
    out["exit_ip"] = None
print(json.dumps(out))
'''


def blocked(answer):
    """NetShield answers blocked names with NXDOMAIN or an unroutable address."""
    if "error" in answer:
        return None
    return answer["rcode"] == 3 or any(ip in ("0.0.0.0", "127.0.0.1") for ip in answer["a"])


def look(srv, priv, label):
    with ra.tunnel_ns(srv, priv) as (ns, _, _):
        p = ra.in_ns(ns, PROBE_CODE.replace("NAMES", repr([AD_DOMAIN, CONTROL_DOMAIN])))
    try:
        r = json.loads(p.stdout)
    except ValueError:
        r = {"error": (p.stderr.strip().splitlines() or ["no output"])[-1][:200]}
    ad, ctl = r.get(AD_DOMAIN, {}), r.get(CONTROL_DOMAIN, {})
    row = {"step": label, "ad": ad, "ad_blocked": blocked(ad) if ad else None,
           "control": ctl, "control_blocked": blocked(ctl) if ctl else None,
           "exit_ip": r.get("exit_ip"), "error": r.get("error")}
    print(f"   {label}: ad_blocked={row['ad_blocked']} control_blocked={row['control_blocked']} "
          f"exit={row['exit_ip']}")
    return row


def series(name, srv, priv, offsets, since, stop_when):
    rows, hits = [], 0
    for off in offsets:
        delay = since + off - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        row = look(srv, priv, f"{name} t+{round(time.monotonic() - since)}s")
        rows.append(row)
        hits = hits + 1 if stop_when(row) else 0
        if hits >= 2:
            break
    ra.report["tests"].append({"test": name, "ok": True, "result": rows})
    return rows


def main():
    ap = argparse.ArgumentParser(description="Measure how fast a NetShield change applies.")
    ap.add_argument("--out", default=f"protonvpn-netshield-{time.strftime('%Y%m%d-%H%M%S')}.json")
    args = ap.parse_args()
    print(f"run-netshield {VERSION}")
    ra.report["version"] = VERSION
    if subprocess.run(["sudo", "-v"]).returncode != 0 or \
            ra.run_test("tunnel_plumbing", ra.t_tunnel_plumbing) is None:
        sys.exit("Tunnels can't be set up on this machine.")

    since_log = int(time.time())
    username = ra.secret(input("Proton username: ").strip())
    keyfiles = [os.path.join(probe.STATE_DIR, f"run-netshield-key{i}.pem") for i in (1, 2)]
    keys = []
    try:
        if ra.run_test("login", ra.t_login, username) is None:
            sys.exit("Login failed.")
        s = probe.Session()
        tier = (ra.run_test("account", ra.t_account, s) or {}).get("max_tier") or 0
        ra.run_test("servers_v1", ra.t_servers, s, "v1", tier)
        data = ra.server_lists["v1"]
        _, plain, _ = ra.pick_servers(data, tier)
        if not plain:
            sys.exit("No usable server found.")
        print(f"Server: {plain['Name']}")
        ra.report["server"] = plain["Name"]

        for path in keyfiles:
            if os.path.exists(path):
                os.remove(path)
            probe.KEY_FILE = path
            keys.append(probe.load_or_create_key())
        priv1, _ = ra.key_material(keys[0])
        priv2, _ = ra.key_material(keys[1])

        print("1: key 1, NetShield off")
        ra.run_test("cert_key1_off", ra.t_cert, s, keys[0], OFF, False)
        base = series("baseline_off", plain, priv1, [SETTLE], time.monotonic(), lambda r: False)
        if base[0]["ad_blocked"]:
            print("   The ad domain is blocked even with NetShield off: results are inconclusive.")

        subprocess.run(["sudo", "-v"])
        print("2: key 1 renewed with NetShield 2")
        ra.run_test("cert_key1_on", ra.t_cert, s, keys[0], ON)
        renew = series("renewed_on", plain, priv1, [SETTLE, 30, 60, 120, 240, 360, 480],
                       time.monotonic(), lambda r: r["ad_blocked"])

        subprocess.run(["sudo", "-v"])
        print("3: key 2, created with NetShield 2")
        ra.run_test("cert_key2_on", ra.t_cert, s, keys[1], ON, False)
        fresh = series("new_key_on", plain, priv2, [SETTLE, 30], time.monotonic(),
                       lambda r: r["ad_blocked"])

        ra.report["summary"] = {
            "baseline_ad_blocked": base[0]["ad_blocked"],
            "renewed_first_blocked_at": next((r["step"] for r in renew if r["ad_blocked"]), None),
            "new_key_blocked": [r["ad_blocked"] for r in fresh],
            "control_ever_blocked": any(r["control_blocked"] for r in base + renew + fresh),
            "exit_ips_key1": sorted({r["exit_ip"] for r in base + renew if r["exit_ip"]}),
            "exit_ips_key2": sorted({r["exit_ip"] for r in fresh if r["exit_ip"]}),
        }
    finally:
        s = probe.Session()
        for i, key in enumerate(keys, 1):
            try:
                ra.run_test(f"cert_revoke_key{i}", ra.t_revoke, s, key)
            except Exception as e:
                print(f"Revoke failed ({e}): remove 'openwrt-protonvpn-test' in the dashboard.")
        if s.uid:
            ra.run_test("logout", lambda: probe.cmd_logout(None))
        for path in keyfiles:
            os.path.exists(path) and os.remove(path)

    ra.report["api_calls"] = ra.call_shapes(since_log)
    probe.write_private(args.out, ra.sanitise(json.dumps(ra.report, indent=1, default=str)) + "\n")
    print(f"\nWrote {args.out}")
    print(ra.sanitise(json.dumps(ra.report.get("summary", {}), indent=1)))


if __name__ == "__main__":
    main()
