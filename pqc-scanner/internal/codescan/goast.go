package codescan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
)

// api describes a crypto call to flag: matched by import path and function name.
type api struct {
	alg, cat string
	risk     model.Risk
}

var goAPIs = map[string]map[string]api{
	"crypto/rsa": all("RSA", "public-key", model.Vulnerable,
		"GenerateKey", "GenerateMultiPrimeKey", "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15", "VerifyPSS",
		"EncryptOAEP", "DecryptOAEP", "EncryptPKCS1v15", "DecryptPKCS1v15"),
	"crypto/ecdsa":   all("ECDSA", "signature", model.Vulnerable, "GenerateKey", "Sign", "SignASN1", "Verify", "VerifyASN1"),
	"crypto/ed25519": all("Ed25519", "signature", model.Vulnerable, "GenerateKey", "Sign", "Verify"),
	"crypto/dsa":     all("DSA", "signature", model.Vulnerable, "GenerateKey", "GenerateParameters", "Sign", "Verify"),
	"crypto/ecdh":    all("ECDH", "key-exchange", model.Vulnerable, "X25519", "P256", "P384", "P521"),
	"crypto/sha1":    all("SHA-1", "hash", model.Weakened, "New", "Sum"),
	"crypto/md5":     all("MD5", "hash", model.Weakened, "New", "Sum"),
	"crypto/des":     all("3DES/DES", "cipher", model.Weakened, "NewCipher", "NewTripleDESCipher"),
	"crypto/rc4":     all("RC4", "cipher", model.Weakened, "NewCipher"),
	// Positive detection: PQC already in use.
	"crypto/mlkem": {
		"GenerateKey768":          {"ML-KEM-768", "key-exchange", model.Safe},
		"GenerateKey1024":         {"ML-KEM-1024", "key-exchange", model.Safe},
		"NewEncapsulationKey768":  {"ML-KEM-768", "key-exchange", model.Safe},
		"NewEncapsulationKey1024": {"ML-KEM-1024", "key-exchange", model.Safe},
	},
}

func all(alg, cat string, r model.Risk, names ...string) map[string]api {
	m := map[string]api{}
	for _, n := range names {
		m[n] = api{alg, cat, r}
	}
	return m
}

// scanGoFile parses a Go file and reports crypto API calls. It resolves import
// aliases, ignores comments and strings, and extracts RSA key sizes and ECDSA
// curves from call arguments. ok is false if the file does not parse.
func scanGoFile(path string) (out []model.Finding, ok bool) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, false
	}
	// local name -> import path, for crypto packages we care about.
	names := map[string]string{}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if _, hit := goAPIs[p]; !hit {
			continue
		}
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = p
	}
	if len(names) == 0 {
		return nil, true
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, isCall := n.(*ast.CallExpr)
		if !isCall {
			return true
		}
		sel, isSel := call.Fun.(*ast.SelectorExpr)
		if !isSel {
			return true
		}
		id, isID := sel.X.(*ast.Ident)
		// id.Obj != nil means a local variable shadows the package name.
		if !isID || id.Obj != nil {
			return true
		}
		pkg, hit := names[id.Name]
		if !hit {
			return true
		}
		a, hit := goAPIs[pkg][sel.Sel.Name]
		if !hit {
			return true
		}
		alg, detail := a.alg, id.Name+"."+sel.Sel.Name+" ("+pkg+")"
		switch {
		case pkg == "crypto/rsa" && sel.Sel.Name == "GenerateKey" && len(call.Args) == 2:
			if bits := intLit(call.Args[1]); bits > 0 {
				alg = "RSA-" + strconv.Itoa(bits)
			}
		case pkg == "crypto/ecdsa" && sel.Sel.Name == "GenerateKey" && len(call.Args) == 2:
			if c, isC := call.Args[0].(*ast.CallExpr); isC {
				if s, isS := c.Fun.(*ast.SelectorExpr); isS && strings.HasPrefix(s.Sel.Name, "P") {
					alg = "ECDSA-" + s.Sel.Name
				}
			}
		}
		pos := fset.Position(call.Pos())
		out = append(out, model.Finding{
			Source: "code", Location: path + ":" + strconv.Itoa(pos.Line), Category: a.cat,
			Algorithm: alg, Risk: a.risk, Detail: detail,
			Recommendation: model.Recommend(a.cat, a.risk)})
		return true
	})
	return out, true
}

func intLit(e ast.Expr) int {
	if l, ok := e.(*ast.BasicLit); ok && l.Kind == token.INT {
		n, _ := strconv.Atoi(l.Value)
		return n
	}
	return 0
}
