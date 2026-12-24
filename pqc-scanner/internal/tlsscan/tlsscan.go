// Package tlsscan probes a TLS endpoint. Only scan hosts you are authorised to test.
package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/certscan"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
)

var versions = []struct {
	id   uint16
	name string
}{
	{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"},
	{tls.VersionTLS12, "TLS 1.2"}, {tls.VersionTLS13, "TLS 1.3"},
}

var groups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
}

func SplitTarget(t string) (host, port string) {
	h, p, err := net.SplitHostPort(t)
	if err != nil {
		return t, "443"
	}
	return h, p
}

func dial(host, port string, timeout time.Duration, cfg *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

func config(host string, min, max uint16) *tls.Config {
	return &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: min, MaxVersion: max}
}

// parallel runs fn for each index with bounded concurrency.
func parallel(n, workers int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// Scan enumerates protocol versions, TLS 1.2 cipher suites, key-exchange groups
// (including hybrid PQC) and the certificate chain's leaf.
func Scan(target string, timeout time.Duration) ([]model.Finding, error) {
	host, port := SplitTarget(target)
	loc := net.JoinHostPort(host, port)
	var out []model.Finding
	add := func(cat, alg string, r model.Risk, detail string) {
		out = append(out, model.Finding{Source: "tls", Location: loc, Category: cat, Algorithm: alg,
			Risk: r, Detail: detail, Recommendation: model.Recommend(cat, r)})
	}

	// Protocol versions.
	supported := map[uint16]bool{}
	var leaf *x509.Certificate
	var mu sync.Mutex
	parallel(len(versions), 4, func(i int) {
		v := versions[i]
		st, err := dial(host, port, timeout, config(host, v.id, v.id))
		if err != nil {
			return
		}
		mu.Lock()
		supported[v.id] = true
		if leaf == nil && len(st.PeerCertificates) > 0 {
			leaf = st.PeerCertificates[0]
		}
		mu.Unlock()
	})
	if len(supported) == 0 {
		return nil, fmt.Errorf("%s: no TLS handshake succeeded", loc)
	}
	for _, v := range versions {
		if !supported[v.id] {
			continue
		}
		r := model.Safe
		if v.id < tls.VersionTLS12 {
			r = model.Weakened
		}
		add("protocol", v.name, r, "supported")
	}

	// TLS 1.2 cipher suites.
	if supported[tls.VersionTLS12] {
		suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
		ok := make([]bool, len(suites))
		parallel(len(suites), 8, func(i int) {
			cfg := config(host, tls.VersionTLS12, tls.VersionTLS12)
			cfg.CipherSuites = []uint16{suites[i].ID}
			_, err := dial(host, port, timeout, cfg)
			ok[i] = err == nil
		})
		for i, s := range suites {
			if ok[i] {
				add("cipher", s.Name, model.ClassifySuite(s.Name), "TLS 1.2 suite accepted")
			}
		}
	}

	// Key-exchange groups, probed one at a time. TLS 1.3 first, then 1.2 for classical.
	if supported[tls.VersionTLS13] {
		ok := make([]bool, len(groups))
		parallel(len(groups), 7, func(i int) {
			cfg := config(host, tls.VersionTLS13, tls.VersionTLS13)
			cfg.CurvePreferences = []tls.CurveID{groups[i]}
			st, err := dial(host, port, timeout, cfg)
			ok[i] = err == nil && st.CurveID == groups[i]
		})
		anyPQ := false
		for i, g := range groups {
			if !ok[i] {
				continue
			}
			_, r := model.Classify(g.String())
			if r == model.Safe {
				anyPQ = true
			}
			add("key-exchange", g.String(), r, "TLS 1.3 group accepted")
		}
		if !anyPQ {
			add("key-exchange", "no hybrid PQC group", model.Vulnerable,
				"server did not accept any ML-KEM hybrid group")
		}
	}

	if leaf != nil {
		out = append(out, certscan.Analyze(leaf, "tls", loc)...)
	}
	return out, nil
}
