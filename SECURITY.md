# Security Policy

QuantumShield is a security tool, so we take vulnerabilities seriously.

## Reporting
Please **do not** file public issues for security problems. Use GitHub's
"Report a vulnerability" (private security advisory) on this repository, or email
TODO-set-security-contact@example.org. We aim to acknowledge within 3 business days
and to provide a fix or mitigation plan within 30 days.

## Scope
In scope: the CLI, dashboard (path traversal, XSS, unintended network exposure),
parsing of untrusted input (certificates, source files, server responses), and
incorrect risk classification that could give false assurance.

## Responsible use
The scanner opens connections to hosts you name. Only scan systems you own or have
written permission to test. The dashboard has no authentication and binds to
localhost by default; do not expose it to untrusted networks.

## Supported versions
Only the latest release receives security fixes while the project is pre-1.0.
