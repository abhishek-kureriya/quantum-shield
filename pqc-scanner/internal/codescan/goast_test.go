package codescan

import (
	"os"
	"path/filepath"
	"testing"
)

const sample = `package x

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	r "crypto/rsa"
	"crypto/rand"
)

// we do not use RSA or ECDSA here
var s = "rsa.GenerateKey"

func f() {
	r.GenerateKey(rand.Reader, 3072)
	ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mlkem.GenerateKey768()
}

func shadow() {
	rsa := struct{ GenerateKey func() }{}
	rsa.GenerateKey()
}
`

func TestGoAST(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.go")
	os.WriteFile(p, []byte(sample), 0o644)
	got, ok := scanGoFile(p)
	if !ok {
		t.Fatal("parse failed")
	}
	want := map[string]bool{"RSA-3072": true, "ECDSA-P384": true, "ML-KEM-768": true}
	if len(got) != len(want) {
		t.Fatalf("want %d findings (no comment/string/shadow hits), got %+v", len(want), got)
	}
	for _, f := range got {
		if !want[f.Algorithm] {
			t.Errorf("unexpected %s", f.Algorithm)
		}
	}
}

func TestRegexFallbackStillRunsOnBrokenGo(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.go")
	os.WriteFile(p, []byte("package x\nfunc ( {\n rsa.GenerateKey\n"), 0o644)
	f, err := Scan(p)
	if err != nil || len(f) == 0 {
		t.Fatalf("fallback failed: %v %v", f, err)
	}
}
