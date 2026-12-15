#!/usr/bin/env python3
"""Timing tests: how long Proton takes to apply a certificate change.

    ./run-timing.py [--out FILE]

run-all.py showed results that depend on *when* a tunnel is opened: a new
key handshakes at once but passes no traffic for a while, a revoked key kept
working for 30 s, and the exit IP didn't follow the Bouncing label reliably.
This script repeats tunnels on a fixed clock after each change, so each delay
can be measured. It takes about 15 minutes and needs sudo, like run-all.py.

Phases, all on one physical machine shared by two logical servers A and B:
  A  new certificate: when does traffic start?
  B  no Bouncing: which exit IPs do repeated sessions get?
  C  Bouncing = A's label, then B's: when (if ever) does the exit IP follow?
  D  revoke: when do new sessions stop working?
Output is sanitised exactly like run-all.py.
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
DEFAULTS = {"NetShieldLevel": 0, "RandomNAT": True, "PortForwarding": False, "SplitTCP": True}


def tunnel_series(name, srv, priv, offsets, since, stop_after_fails=None):
    """Open a fresh tunnel at each offset (seconds after `since`); record each."""
    rows, fails = [], 0
    for off in offsets:
        delay = since + off - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        r = ra.t_tunnel(srv, priv)
        row = {"t": round(time.monotonic() - since), "server": srv["Name"],
               "handshake": r["handshake"], "traffic": r["traffic"],
               "exit_ip": r["seen_exit_ip"], "error": r["error"]}
        rows.append(row)
        print(f"   {name} t+{row['t']:>3}s {srv['Name']}: handshake={row['handshake']} "
              f"traffic={row['traffic']} exit={row['exit_ip']}")
        fails = fails + 1 if not row["traffic"] else 0
        if stop_after_fails and fails >= stop_after_fails:
            break
    ra.report["tests"].append({"test": name, "ok": True, "result": rows})
    return rows


def first_traffic(rows):
    return next((r["t"] for r in rows if r["traffic"]), None)


def main():
    ap = argparse.ArgumentParser(description="Measure Proton's certificate propagation delays.")
    ap.add_argument("--out", default=f"protonvpn-timing-{time.strftime('%Y%m%d-%H%M%S')}.json")
    args = ap.parse_args()
    print(f"run-timing {VERSION}")
    ra.report["version"] = VERSION

    if subprocess.run(["sudo", "-v"]).returncode != 0 or \
            ra.run_test("tunnel_plumbing", ra.t_tunnel_plumbing) is None:
        sys.exit("Tunnels can't be set up on this machine; nothing to measure.")

    since_log = int(time.time())
    username = ra.secret(input("Proton username: ").strip())
    probe.KEY_FILE = os.path.join(probe.STATE_DIR, "run-timing-key.pem")
    if os.path.exists(probe.KEY_FILE):
        os.remove(probe.KEY_FILE)
    try:
        if ra.run_test("login", ra.t_login, username) is None:
            sys.exit("Login failed.")
        s = probe.Session()
        tier = (ra.run_test("account", ra.t_account, s) or {}).get("max_tier") or 0
        ra.run_test("servers_v1", ra.t_servers, s, "v1", tier)
        data = ra.server_lists["v1"]
        ra.report["running_behind_proton_vpn"] = ra.behind_proton(data)
        siblings, _, _ = ra.pick_servers(data, tier)
        if len(siblings) < 2:
            sys.exit("No machine with two differently labelled servers found.")
        a, b = siblings
        la, lb = ra.online_phys(a)["Label"], ra.online_phys(b)["Label"]
        ra.report["machine"] = {"a": a["Name"], "label_a": la, "b": b["Name"], "label_b": lb,
                                "listed_exit_ip": ra.online_phys(a)["ExitIP"]}
        print(f"Machine: {a['Name']} (label {la}) and {b['Name']} (label {lb})")

        key = probe.load_or_create_key()
        priv, _ = ra.key_material(key)
        subprocess.run(["sudo", "-v"])

        print("Phase A: new certificate, defaults")
        ra.run_test("cert_create", ra.t_cert, s, key, DEFAULTS, False)
        t0 = time.monotonic()
        pa = tunnel_series("A_new_cert", a, priv, [0, 10, 20, 40, 60, 90, 120, 180], t0)

        print("Phase B: no Bouncing, repeated sessions")
        t1 = time.monotonic()
        tunnel_series("B_no_bouncing", a, priv, [0, 15, 30], t1)
        tunnel_series("B_no_bouncing_sibling", b, priv, [45, 60], t1)

        offsets = [0, 30, 60, 120, 180]
        subprocess.run(["sudo", "-v"])
        print(f"Phase C1: Bouncing = {la} ({a['Name']})")
        ra.run_test(f"cert_bouncing {la}", ra.t_cert, s, key, dict(DEFAULTS, Bouncing=la))
        pc1 = tunnel_series(f"C_bouncing_{la}", a, priv, offsets, time.monotonic())
        print(f"Phase C2: Bouncing = {lb} ({b['Name']})")
        ra.run_test(f"cert_bouncing {lb}", ra.t_cert, s, key, dict(DEFAULTS, Bouncing=lb))
        pc2 = tunnel_series(f"C_bouncing_{lb}", b, priv, offsets, time.monotonic())

        subprocess.run(["sudo", "-v"])
        print("Phase D: revoke")
        ra.run_test("cert_revoke", ra.t_revoke, s, key)
        pd = tunnel_series("D_after_revoke", a, priv, [0, 30, 60, 120, 180, 240, 300],
                           time.monotonic(), stop_after_fails=2)

        ra.report["summary"] = {
            "new_cert_first_traffic_s": first_traffic(pa),
            "exit_ips_bouncing_a": sorted({r["exit_ip"] for r in pc1 if r["exit_ip"]}),
            "exit_ips_bouncing_b": sorted({r["exit_ip"] for r in pc2 if r["exit_ip"]}),
            "revoked_last_traffic_s": max((r["t"] for r in pd if r["traffic"]), default=None),
            "revoked_first_failure_s": next((r["t"] for r in pd if not r["traffic"]), None),
        }
        ra.run_test("logout", lambda: probe.cmd_logout(None))
    finally:
        # Never leave the test certificate behind, whatever happened above.
        if probe.Session().uid and os.path.exists(probe.KEY_FILE):
            try:
                ra.t_revoke(probe.Session(), probe.load_or_create_key())
                probe.cmd_logout(None)
            except Exception as e:
                print(f"Cleanup failed ({e}): revoke 'openwrt-protonvpn-test' in the dashboard.")
        os.path.exists(probe.KEY_FILE) and os.remove(probe.KEY_FILE)

    ra.report["api_calls"] = ra.call_shapes(since_log)
    probe.write_private(args.out, ra.sanitise(json.dumps(ra.report, indent=1, default=str)) + "\n")
    print(f"\nWrote {args.out}")
    print(ra.sanitise(json.dumps(ra.report.get("summary", {}), indent=1)))


if __name__ == "__main__":
    main()
