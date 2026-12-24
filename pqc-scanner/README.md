# quantumshield (pqc-scanner)

Go CLI for post-quantum cryptography discovery. Only scan systems you are authorised to test.

    go build -o bin/quantumshield ./cmd/quantumshield
    bin/quantumshield scan tls example.com:443
    bin/quantumshield scan certificates ./certs
    bin/quantumshield scan code ./project
    bin/quantumshield inventory export --format csv
    bin/quantumshield report --format html -o report.html --fail-on-vulnerable
    bin/quantumshield dashboard            # http://127.0.0.1:8080, live view of the inventory

