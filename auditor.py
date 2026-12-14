#!/usr/bin/env python3
"""
tls-cert-auditor
Lightweight CLI utility to inspect TLS certificate details, negotiated protocol
versions, cipher suites, and essential HTTP security headers.
"""

import argparse
import json
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from typing import Any

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def inspect_tls(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
            cipher = ssock.cipher()
            protocol = ssock.version()

    not_after_str = cert.get("notAfter")
    days_remaining = None
    if not_after_str:
        expires = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        days_remaining = (expires - datetime.now(timezone.utc)).days

    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    san = [entry[1] for entry in cert.get("subjectAltName", ())]

    return {
        "host": hostname,
        "port": port,
        "protocol": protocol,
        "cipher": cipher[0] if cipher else None,
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName"),
        "issuer_org": issuer.get("organizationName"),
        "valid_from": cert.get("notBefore"),
        "valid_until": not_after_str,
        "days_remaining": days_remaining,
        "san_count": len(san),
        "san": san,
    }


def inspect_http_headers(hostname: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    url = f"https://{hostname}:{port}/" if port != 443 else f"https://{hostname}/"
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "tls-cert-auditor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            present = {}
            missing = []
            for h in SECURITY_HEADERS:
                val = headers.get(h.lower())
                if val is not None:
                    present[h] = val
                else:
                    missing.append(h)
            return {
                "status_code": resp.status,
                "present_security_headers": present,
                "missing_security_headers": missing,
            }
    except Exception as exc:
        return {"error": str(exc)}


def print_human_report(tls_info: dict[str, Any], header_info: dict[str, Any]) -> None:
    print(f"\n=== TLS & Header Audit: {tls_info['host']}:{tls_info['port']} ===")
    print(f"Protocol        : {tls_info['protocol']}")
    print(f"Cipher Suite    : {tls_info['cipher']}")
    print(f"Subject CN      : {tls_info['subject_cn']}")
    print(f"Issuer          : {tls_info['issuer_cn']} ({tls_info['issuer_org']})")
    print(f"Valid Until     : {tls_info['valid_until']} ({tls_info['days_remaining']} days left)")
    print(f"SAN Entries     : {tls_info['san_count']}")

    if "error" in header_info:
        print(f"\nHTTP Headers    : Could not fetch ({header_info['error']})")
        return

    print(f"\nHTTP Status     : {header_info['status_code']}")
    print("Present Security Headers:")
    if header_info["present_security_headers"]:
        for k, v in header_info["present_security_headers"].items():
            print(f"  [+] {k}: {v}")
    else:
        print("  (none)")

    print("Missing Security Headers:")
    if header_info["missing_security_headers"]:
        for h in header_info["missing_security_headers"]:
            print(f"  [-] {h}")
    else:
        print("  (none)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit TLS certificate validity, protocol version, and HTTP security headers."
    )
    parser.add_argument("host", help="Target hostname (e.g., example.com)")
    parser.add_argument("-p", "--port", type=int, default=443, help="Target TCP port (default: 443)")
    parser.
