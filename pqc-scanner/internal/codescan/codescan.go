// Package codescan finds quantum-vulnerable crypto API usage in source trees.
package codescan

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
)

type rule struct {
	re       *regexp.Regexp
	alg, cat string
	risk     model.Risk
}

func r(p, alg, cat string, risk model.Risk) rule {
	return rule{regexp.MustCompile(p), alg, cat, risk}
}

var rules = []rule{
	r(`\bRSA\b|rsa\.(GenerateKey|generate_private_key)|RSA\.generate|getInstance\("RSA"|generateKeyPairSync\(['"]rsa`, "RSA", "public-key", model.Vulnerable),
	r(`\bECDSA\b|ecdsa\.GenerateKey|ec\.generate_private_key|generateKeyPairSync\(['"]ec['"]|getInstance\("EC"`, "ECDSA", "signature", model.Vulnerable),
	r(`\bECDH\b|\bX25519\b|ecdh\.`, "ECDH/X25519", "key-exchange", model.Vulnerable),
	r(`\bEd25519\b|\bEd448\b`, "EdDSA", "signature", model.Vulnerable),
	r(`\bDiffieHellman\b|\bDHE\b|createDiffieHellman`, "DH", "key-exchange", model.Vulnerable),
	r(`\bDSA\b`, "DSA", "signature", model.Vulnerable),
	r(`(?i)\bSHA-?1\b|hashlib\.sha1|sha1\.New|\bMD5\b|hashlib\.md5|md5\.New`, "SHA-1/MD5", "hash", model.Weakened),
	r(`\b3DES\b|DESede|\bRC4\b|des\.NewTripleDESCipher|rc4\.NewCipher`, "3DES/RC4", "cipher", model.Weakened),
}

var exts = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".java": true, ".go": true, ".rs": true, ".c": true,
	".cc": true, ".cpp": true, ".h": true, ".cs": true, ".rb": true, ".php": true, ".kt": true,
	".swift": true, ".yaml": true, ".yml": true, ".conf": true, ".json": true,
}
var skipDirs = map[string]bool{".git": true, "node_modules": true, "venv": true, ".venv": true,
	"__pycache__": true, "target": true, "dist": true, "build": true, "vendor": true}

func Scan(path string) ([]model.Finding, error) {
	var out []model.Finding
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != path && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if p != path && !exts[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		if strings.EqualFold(filepath.Ext(p), ".go") {
			if found, ok := scanGoFile(p); ok {
				out = append(out, found...)
				return nil // AST result replaces regex for parseable Go files
			}
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for n := 1; sc.Scan(); n++ {
			line := sc.Text()
			for _, ru := range rules {
				if ru.re.MatchString(line) {
					out = append(out, model.Finding{
						Source: "code", Location: p + ":" + strconv.Itoa(n), Category: ru.cat, Algorithm: ru.alg,
						Risk: ru.risk, Detail: truncate(strings.TrimSpace(line), 160),
						Recommendation: model.Recommend(ru.cat, ru.risk)})
				}
			}
		}
		return nil
	})
	return out, err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
