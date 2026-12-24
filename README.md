# QuantumShield

Open-source tooling to help organisations find and migrate away from quantum-vulnerable cryptography.

| Component | Status | Purpose |
|---|---|---|
| [`pqc-scanner`](pqc-scanner) | alpha | Cryptographic discovery CLI + dashboard (TLS, certificates, source code) |
| `pqc-sdk` | planned | Developer integration toolkit |
| `pqc-benchmark` | planned | PQC performance testing |
| `pqc-tls`, `pqc-certificates`, `pqc-key-manager`, `pqc-sign`, `pqc-dashboard`, `pqc-docs`, `pqc-labs` | planned | See [ROADMAP](ROADMAP.md) |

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
