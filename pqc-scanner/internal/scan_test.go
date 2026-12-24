package internal_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/certscan"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/codescan"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/inventory"
)

func writeCert(t *testing.T, path string, key any, pub any) {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func TestCertsCodeInventory(t *testing.T) {
	dir := t.TempDir()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	writeCert(t, filepath.Join(dir, "a.pem"), rk, &rk.PublicKey)
	writeCert(t, filepath.Join(dir, "b.crt"), ek, &ek.PublicKey)
	os.WriteFile(filepath.Join(dir, "x.py"), []byte("k = rsa.generate_private_key(1,2)\nhashlib.sha1()\n"), 0o644)

	cf, err := certscan.Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range cf {
		if f.Category == "public-key" {
			got[f.Algorithm] = true
		}
	}
	if !got["RSA-2048"] || !got["ECDSA-P-256"] {
		t.Errorf("unexpected public keys: %v", got)
	}

	codef, _ := codescan.Scan(dir)
	if len(codef) != 2 {
		t.Errorf("want 2 code findings, got %d", len(codef))
	}

	inv := filepath.Join(dir, "inv.json")
	inventory.Add(inv, cf)
	n, _ := inventory.Add(inv, cf) // re-scan must not duplicate
	if n != len(cf) {
		t.Errorf("inventory size %d want %d", n, len(cf))
	}
}
