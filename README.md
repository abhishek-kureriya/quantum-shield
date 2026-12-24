# QuantumShield

**Find and prioritize quantum-vulnerable cryptography before "harvest now, decrypt later" becomes a breach.**

QuantumShield is an open-source post-quantum cryptography (PQC) discovery and
readiness toolkit. Its scanner builds an inventory of the cryptography you actually
use, flags what Shor's algorithm will break (RSA, ECDSA, ECDH, DH), and tells you what
to migrate to (ML-KEM / FIPS 203, ML-DSA / FIPS 204, SLH-DSA / FIPS 205).

## What it scans
- **TLS endpoints:** protocol versions, accepted cipher suites, key-exchange groups, and
  hybrid PQC support such as X25519MLKEM768. It also flags static-RSA suites that lack forward secrecy.
- **X.509 certificates:** public-key and signature algorithms, with key sizes (PEM/DER, recursive).
- **Source code:**
  - **Go:** real AST analysis. It resolves import aliases, reads key sizes and curves
    (`RSA-3072`, `ECDSA-P384`), ignores comments, strings and shadowed names, and detects
    PQC already in use (`crypto/mlkem`).
  - **Python, Java, JS/TS, C/C++, C#, Rust and more:** regex-based pattern matching. It is
    fast and broad but less precise, so expect some false positives. AST support for more
    languages is planned.

## Output
Findings land in a persistent inventory with quantum-risk ratings and migration advice.
Export to JSON/CSV, generate text/JSON/HTML reports, gate CI with `--fail-on-vulnerable`,
or explore results in the built-in local web dashboard.

## Components

| Component | Status | Purpose |
|---|---|---|
| [`pqc-scanner`](pqc-scanner) | alpha | Cryptographic discovery CLI + dashboard (TLS, certificates, source code) |
| `pqc-sdk` | planned | Developer integration toolkit |
| `pqc-benchmark` | planned | PQC performance testing |
| `pqc-tls`, `pqc-certificates`, `pqc-key-manager`, `pqc-sign`, `pqc-dashboard`, `pqc-docs`, `pqc-labs` | planned | Later phases |

## Quick start

    cd pqc-scanner && make install PREFIX=$HOME/.local
    quantumshield scan tls example.com:443
    quantumshield scan certificates ./certs
    quantumshield scan code ./project
    quantumshield report --format html -o report.html
    quantumshield dashboard

Only scan systems you are authorised to test.

## Contributing

We welcome contributions from inside and outside our organisation. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); look for issues labelled `good first issue`.
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Licensed under [Apache-2.0](LICENSE).
