package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/certscan"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/codescan"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/dashboard"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/inventory"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/report"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/tlsscan"
)

var version = "0.2.0" // overridden at build time via -ldflags

const usage = `quantumshield - post-quantum cryptography discovery

Usage:
  quantumshield scan tls <host[:port]>...   [--timeout 5s]
  quantumshield scan certificates <path>
  quantumshield scan code <path>
  quantumshield inventory export [--format json|csv]
  quantumshield report [--format text|json|html] [-o file] [--fail-on-vulnerable]
  quantumshield dashboard [--addr 127.0.0.1:8080]
  quantumshield version

Global: --inventory <file> (default .quantumshield/inventory.json), --json (scan output)
Scan only systems you are authorised to test.`

// parse allows flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func fail(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(code)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println(usage)
		os.Exit(2)
	}
	cmd, args := hoistGlobals(os.Args[1:])
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	inv := fs.String("inventory", inventory.DefaultPath, "inventory file")
	switch cmd {
	case "version":
		fmt.Println("quantumshield", version)
	case "scan":
		runScan(fs, inv, args)
	case "inventory":
		format := fs.String("format", "json", "json|csv")
		pos := parse(fs, args)
		if len(pos) != 1 || pos[0] != "export" {
			fail(2, "usage: quantumshield inventory export [--format json|csv]")
		}
		items, err := inventory.Load(*inv)
		if err != nil {
			fail(1, "%v", err)
		}
		if err := inventory.Export(os.Stdout, items, *format); err != nil {
			fail(2, "%v", err)
		}
	case "report":
		format := fs.String("format", "text", "text|json|html")
		out := fs.String("o", "", "output file")
		failOn := fs.Bool("fail-on-vulnerable", false, "exit 1 if quantum-vulnerable crypto is found")
		parse(fs, args)
		items, err := inventory.Load(*inv)
		if err != nil {
			fail(1, "%v", err)
		}
		w := os.Stdout
		if *out != "" {
			if w, err = os.Create(*out); err != nil {
				fail(1, "%v", err)
			}
			defer w.Close()
		}
		if err := report.Render(w, items, *format); err != nil {
			fail(2, "%v", err)
		}
		if *failOn && report.HasVulnerable(items) {
			os.Exit(1)
		}
	case "dashboard":
		addr := fs.String("addr", "127.0.0.1:8080", "listen address (keep on localhost; there is no auth)")
		parse(fs, args)
		ln, err := net.Listen("tcp", *addr)
		if err != nil {
			fail(1, "%v", err)
		}
		fmt.Printf("Dashboard: http://%s  (inventory: %s)\n", ln.Addr(), *inv)
		fail(1, "%v", http.Serve(ln, dashboard.Handler(*inv)))
	default:
		fmt.Println(usage)
		os.Exit(2)
	}
}

func runScan(fs *flag.FlagSet, inv *string, args []string) {
	asJSON := fs.Bool("json", false, "print findings as JSON report")
	timeout := fs.Duration("timeout", 5*time.Second, "per-connection timeout")
	pos := parse(fs, args)
	if len(pos) < 2 {
		fail(2, "usage: quantumshield scan tls|certificates|code <target>...")
	}
	kind, targets := pos[0], pos[1:]
	var found []model.Finding
	switch kind {
	case "tls":
		failed := 0
		defer func() {
			if failed == len(targets) {
				os.Exit(1)
			}
		}()
		for _, t := range targets {
			f, err := tlsscan.Scan(t, *timeout)
			if err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				failed++
				continue
			}
			found = append(found, f...)
		}
	case "certificates", "code":
		scan := certscan.Scan
		if kind == "code" {
			scan = codescan.Scan
		}
		f, err := scan(targets[0])
		if err != nil {
			fail(1, "%v", err)
		}
		found = f
	default:
		fail(2, "unknown scan type %q", kind)
	}
	n, err := inventory.Add(*inv, found)
	if err != nil {
		fail(1, "%v", err)
	}
	format := "text"
	if *asJSON {
		format = "json"
	}
	report.Render(os.Stdout, found, format)
	fmt.Fprintf(os.Stderr, "\n%d findings; inventory holds %d (%s)\n", len(found), n, *inv)
}

// hoistGlobals lets global flags precede the subcommand by moving them after it.
func hoistGlobals(argv []string) (string, []string) {
	var lead []string
	for len(argv) > 0 && strings.HasPrefix(argv[0], "-") {
		n := 1
		if (argv[0] == "--inventory" || argv[0] == "-inventory") && len(argv) > 1 {
			n = 2
		}
		lead = append(lead, argv[:n]...)
		argv = argv[n:]
	}
	if len(argv) == 0 {
		return "", lead
	}
	return argv[0], append(lead, argv[1:]...)
}
