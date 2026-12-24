# Contributing to QuantumShield

Thanks for helping! Internal and external contributors follow the same process.

## Getting started
Requires Go (version in `pqc-scanner/go.mod`) and `make`.

    git clone <repo> && cd quantum-shield/pqc-scanner
    make check      # format, vet, tests — must pass before a PR
    make run ARGS="scan code ."

## Workflow
1. Open or comment on an issue before large changes, so we can agree on the approach.
2. Fork (external) or branch (internal) from `main`: `feat/<topic>` or `fix/<topic>`.
3. Keep PRs small and focused; add tests for new behaviour. A new scanner rule needs a positive and a negative test case.
4. Run `make check`. CI runs the same.
5. Open a PR using the template. At least one maintainer review is required.

## Sign-off (DCO)
Certify you have the right to submit your work by signing off each commit:

    git commit -s -m "scanner: detect X"

This adds `Signed-off-by: Your Name <you@example.com>` ([Developer Certificate of Origin](https://developercertificate.org)). Contributions are licensed under Apache-2.0.

## Code guidelines
- Standard library first; justify any new dependency in the PR.
- Classify algorithms through `internal/model` rather than ad-hoc strings, and give every non-safe finding a recommendation.
- Scanners must be safe by default: no network access beyond the targets the user names, no writes outside the inventory file.
- Format with `gofmt`; comments explain *why*, not *what*.

## Adding a detection rule
- Source code (regex): `internal/codescan/codescan.go`
- Go AST APIs: `internal/codescan/goast.go`
- Algorithm risk table: `internal/model/model.go`

## Security
Do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
