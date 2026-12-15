#!/usr/bin/env python3
"""Offline checks for proton-probe.py against Proton's own test vectors.

Usage: selftest.py <path to a python-proton-core checkout>
Needs pynacl only here, as an independent reference for the key derivation.
"""
import base64
import importlib.util
import os
import sys

core = os.path.abspath(sys.argv[1])
here = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location("probe", os.path.join(here, "proton-probe.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

# Proton's vectors and reference SRP server, loaded by path so their package
# imports (proton.session...) resolve inside the checkout.
sys.path.insert(0, core)
sys.path.insert(0, os.path.join(core, "tests"))
from testdata import srp_instances, modulus_instances  # noqa: E402
from testserver import TestServer  # noqa: E402

failures = 0


def check(ok, what):
    global failures
    print(f"{'PASS' if ok else 'FAIL'}  {what}")
    failures += not ok


# 1. Verifier: g^x mod N must equal Proton's recorded verifier.
for inst in srp_instances:
    if inst["Exception"]:
        continue
    n = bytes.fromhex(inst["Modulus"])
    x = probe.to_int(probe.hash_password(inst["Password"].encode(),
                                         base64.b64decode(inst["Salt"]), n, 4))
    v = probe.to_bytes(pow(2, x, probe.to_int(n)))
    check(v == base64.b64decode(inst["Verifier"]), f"verifier {inst['Username']}")

# 2. Full exchange against Proton's reference server: both proofs must match.
for inst in srp_instances:
    if inst["Exception"]:
        continue
    n = bytes.fromhex(inst["Modulus"])
    server = TestServer()
    server.setup(inst["Username"], n, base64.b64decode(inst["Verifier"]))
    B = server.get_challenge()
    A, M, expected = probe.srp_proofs(inst["Password"].encode(), n,
                                      base64.b64decode(inst["Salt"]), B, 4)
    server_proof = server.process_challenge(A, M)
    check(server.get_authenticated() and server_proof == expected,
          f"SRP exchange {inst['Username']}")

# 3. Modulus signature, good and tampered, through gpgv.
for inst in modulus_instances:
    try:
        got = probe.verify_modulus(inst["SignedModulus"])
        ok = inst["Exception"] is None and got == base64.b64decode(inst["Decoded"])
    except SystemExit:
        ok = inst["Exception"] is not None
    check(ok, f"modulus signature ({'valid' if inst['Exception'] is None else 'tampered'})")

# 4. Ed25519 -> X25519 derivation matches libsodium (what Proton's clients use).
import nacl.bindings  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
for _ in range(20):
    k = Ed25519PrivateKey.generate()
    seed = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    pk = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_b64, pub_b64, _ = probe.wg_keys(k)
    ref_sk = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(seed + pk)
    ref_pk = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(pk)
    if base64.b64decode(priv_b64) != ref_sk or base64.b64decode(pub_b64) != ref_pk:
        check(False, "key derivation")
        break
else:
    check(True, "Ed25519 -> X25519 key derivation (20 random keys)")

sys.exit(1 if failures else 0)
