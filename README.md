# tls-cert-auditor

A zero-dependency Python 3 CLI utility for defensive security auditing of HTTPS endpoints. It inspects negotiated TLS protocol versions, cipher suites, X.509 certificate expiration/SAN details, and standard HTTP security headers.

## Features

- Verifies X.509 certificate chain, Subject/Issuer details, Subject Alternative Names (SAN), and remaining validity days
- Reports negotiated TLS version (e.g., TLSv1.3) and active cipher suite
- Checks presence or absence of key HTTP security response headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`)
- Supports both human-readable console reports and `--json` output for CI/CD pipelines or automated asset inventories
- Uses only the Python standard library (`ssl`, `socket`, `urllib`)—no third-party packages required

## Usage

```bash
python3 auditor.py example.com
