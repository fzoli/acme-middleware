#!/usr/bin/env python3
"""Preloads a Traefik acme.json resolver with the fixed keys and the acme-middleware certificates.

Traefik cannot be given a fixed private key, but it renews a stored certificate with the stored key. So the
resolver gets one entry per domain with the fixed key (from your secret store) and the current certificate of that key (POST /cert
of the middleware); from then on Traefik renews it with the same key.

Input (stdin, JSON): acme_json (current file content, may be empty), resolver, and in the same order
domains (e.g. "example.com": certificate *.example.com + example.com), chains (PEM), keys (PEM).
Output (stdout, JSON): {"changed": bool, "reason": str, "acme_json": str (only when changed)}, or {"error": str}
(the caller should hide this run's output, because stdin holds the keys, so errors are reported in the output
and the input is never echoed).

Needs Python 3.9+ and the package cryptography (42 or later). Example:

    jq -n --rawfile acme /store/acme.json --rawfile chain site.crt --rawfile key site.key \
        '{acme_json: $acme, resolver: "mw", domains: ["example.com"], chains: [$chain], keys: [$key]}' |
        contrib/acme_json_preload.py

Write acme_json back while Traefik is stopped (or restart it): Traefik reads acme.json only at start.

An entry is written only when the resolver has no certificate of its fixed key that is at least as new as the
middleware's: a certificate Traefik renewed meanwhile is never overwritten by an older one. The key PEM format may
differ (Traefik writes PKCS#1 back), so keys are compared by their public key.
"""
import base64
import json
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class InputError(Exception):
    pass


def spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def fail(msg: str) -> None:
    json.dump({"error": msg}, sys.stdout)


def merge(certs: list, entry: dict) -> tuple[list, bool, str]:
    """Returns the certificate list, whether it changed, and why."""
    key_pem = entry["key"].encode()
    chain_pem = entry["chain"].encode()
    main_domain, sans = entry["main"], entry["sans"]

    key_spki = spki(serialization.load_pem_private_key(key_pem, password=None).public_key())
    leaf = x509.load_pem_x509_certificates(chain_pem)[0]
    if spki(leaf.public_key()) != key_spki:
        raise InputError(f"{main_domain}: the middleware certificate does not belong to the fixed key")
    names = set(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    if names != {main_domain, *sans}:
        raise InputError(f"{main_domain}: the middleware certificate names {sorted(names)} differ from {[main_domain, *sans]}")

    for c in certs:
        try:
            stored = x509.load_pem_x509_certificates(base64.b64decode(c["certificate"]))[0]
        except Exception:  # unreadable entry: Traefik would renew it with its own key, replace it below
            continue
        if spki(stored.public_key()) == key_spki and stored.not_valid_after_utc >= leaf.not_valid_after_utc:
            return certs, False, f"{main_domain}: stored certificate of the fixed key valid until {stored.not_valid_after_utc}"

    certs = [c for c in certs if (c.get("domain") or {}).get("main") != main_domain]
    certs.append({
        "domain": {"main": main_domain, "sans": sans},
        "certificate": base64.b64encode(chain_pem).decode(),
        "key": base64.b64encode(key_pem).decode(),
        "Store": "default",
    })
    return certs, True, f"{main_domain}: preloaded certificate valid until {leaf.not_valid_after_utc}"


def main() -> None:
    inp = json.load(sys.stdin)
    store = json.loads(inp["acme_json"]) if inp["acme_json"].strip() else {}
    resolver = store.get(inp["resolver"]) or {}
    certs = resolver.get("Certificates") or []

    changed, reasons = False, []
    if not len(inp["domains"]) == len(inp["chains"]) == len(inp["keys"]):
        raise InputError("domains, chains and keys differ in length")
    entries = [{"main": "*." + d, "sans": [d], "chain": c, "key": k} for d, c, k in zip(inp["domains"], inp["chains"], inp["keys"])]
    for entry in entries:
        certs, entry_changed, reason = merge(certs, entry)
        changed |= entry_changed
        reasons.append(reason)
    if not changed:
        json.dump({"changed": False, "reason": "; ".join(reasons)}, sys.stdout)
        return

    resolver["Account"] = resolver.get("Account")  # null: Traefik registers at the middleware on first use
    resolver["Certificates"] = certs
    store[inp["resolver"]] = resolver
    json.dump({"changed": True, "reason": "; ".join(reasons), "acme_json": json.dumps(store, indent=2) + "\n"}, sys.stdout)


if __name__ == "__main__":
    try:
        main()
    except InputError as e:
        fail(str(e))
    except Exception as e:  # noqa: BLE001 - reported to the caller, never with the input
        fail(f"{type(e).__name__}: {e}")
