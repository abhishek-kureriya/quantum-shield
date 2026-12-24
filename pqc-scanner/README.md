# quantumshield (pqc-scanner)

Go CLI for post-quantum cryptography discovery. Only scan systems you are authorised to test.

See the [root README](../README.md#quick-start) for install options. In short, from this folder:

    make build                                      # creates ./bin/quantumshield
    ./bin/quantumshield scan tls example.com:443
    make install PREFIX=$HOME/.local                # optional: installs `quantumshield` (add ~/.local/bin to PATH)

Run `make help` for all targets (`test`, `check`, `release`, `dashboard`, ...).

Commands: `scan tls|certificates|code`, `inventory export`, `report`, `dashboard`, `version`.
