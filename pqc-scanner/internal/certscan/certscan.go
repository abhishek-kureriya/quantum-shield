// Package certscan inspects X.509 certificates for quantum-vulnerable algorithms.
package certscan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
)

var suffixes = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true}

// Analyze returns the public-key and signature findings for one certificate.
func Analyze(c *x509.Certificate, source, location string) []model.Finding {
	var pk string
	risk := model.Vulnerable
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		pk = fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		pk = "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		pk = "Ed25519"
	default:
		pk, risk = c.PublicKeyAlgorithm.String(), model.Unknown
		if strings.HasPrefix(pk, "unknown") {
			pk = "unrecognised (possible PQC)"
		}
	}
	sig := c.SignatureAlgorithm.String()
	_, sigRisk := model.Classify(sig)
	if sigRisk == model.Unknown && strings.HasPrefix(sig, "unknown") {
		sig = "unrecognised (possible PQC)"
	}
	detail := "subject=" + c.Subject.String() + " expires=" + c.NotAfter.Format("2006-01-02")
	return []model.Finding{
		{Source: source, Location: location, Category: "public-key", Algorithm: pk, Risk: risk,
			Detail: detail, Recommendation: model.Recommend("public-key", risk)},
		{Source: source, Location: location, Category: "signature", Algorithm: sig, Risk: sigRisk,
			Detail: detail, Recommendation: model.Recommend("signature", sigRisk)},
	}
}

func parse(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	if strings.Contains(string(data), "-----BEGIN CERTIFICATE-----") {
		for {
			var b *pem.Block
			b, data = pem.Decode(data)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				out = append(out, c)
			}
		}
		return out
	}
	if c, err := x509.ParseCertificate(data); err == nil {
		out = append(out, c)
	}
	return out
}

// Scan walks path (file or directory) and analyses every certificate found.
func Scan(path string) ([]model.Finding, error) {
	var findings []model.Finding
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || (p != path && !suffixes[strings.ToLower(filepath.Ext(p))]) {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, c := range parse(data) {
			findings = append(findings, Analyze(c, "certificate", p)...)
		}
		return nil
	})
	return findings, err
}
