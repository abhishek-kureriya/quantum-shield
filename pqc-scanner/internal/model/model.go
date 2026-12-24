// Package model holds the shared finding type and quantum-risk classification.
package model

import "strings"

type Risk string

const (
	Vulnerable Risk = "quantum-vulnerable" // broken by Shor's algorithm
	Weakened   Risk = "quantum-weakened"   // legacy or weak regardless of quantum
	Safe       Risk = "quantum-safe"
	Unknown    Risk = "unknown"
)

// Severity orders risks for sorting; higher is worse.
func (r Risk) Severity() int {
	switch r {
	case Vulnerable:
		return 3
	case Weakened:
		return 2
	case Unknown:
		return 1
	}
	return 0
}

type Finding struct {
	Source         string `json:"source"`   // tls | certificate | code
	Location       string `json:"location"` // host:port, file, file:line
	Category       string `json:"category"` // protocol | key-exchange | cipher | public-key | signature | hash
	Algorithm      string `json:"algorithm"`
	Risk           Risk   `json:"risk"`
	Detail         string `json:"detail,omitempty"`
	Recommendation string `json:"recommendation,omitempty"`
	ScannedAt      string `json:"scanned_at,omitempty"`
}

// Key identifies a finding for de-duplication in the inventory.
func (f Finding) Key() string {
	return strings.Join([]string{f.Source, f.Location, f.Category, f.Algorithm}, "|")
}

type rule struct {
	needle, name string
	risk         Risk
}

// Matched in order against the normalised (upper-case, no separators) text.
var rules = []rule{
	{"MLKEM", "ML-KEM", Safe}, {"KYBER", "ML-KEM", Safe},
	{"MLDSA", "ML-DSA", Safe}, {"DILITHIUM", "ML-DSA", Safe},
	{"SLHDSA", "SLH-DSA", Safe}, {"SPHINCS", "SLH-DSA", Safe},
	{"FALCON", "Falcon", Safe}, {"XMSS", "XMSS", Safe},
	{"ED25519", "Ed25519", Vulnerable}, {"ED448", "Ed448", Vulnerable},
	{"X25519", "X25519", Vulnerable}, {"X448", "X448", Vulnerable},
	{"ECDSA", "ECDSA", Vulnerable}, {"ECDH", "ECDH", Vulnerable},
	{"SECP", "ECC", Vulnerable}, {"P256", "ECC", Vulnerable}, {"P384", "ECC", Vulnerable}, {"P521", "ECC", Vulnerable},
	{"RSA", "RSA", Vulnerable}, {"DSA", "DSA", Vulnerable},
	{"DHE", "DH", Vulnerable}, {"FFDHE", "DH", Vulnerable},
	{"3DES", "3DES", Weakened}, {"RC4", "RC4", Weakened}, {"MD5", "MD5", Weakened}, {"SHA1", "SHA-1", Weakened},
	{"AES256", "AES-256", Safe}, {"AES128", "AES-128", Safe}, {"CHACHA20", "ChaCha20", Safe},
}

func norm(s string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToUpper(s))
}

// Classify maps free-form algorithm text to a canonical name and risk.
// Hybrids such as X25519MLKEM768 are safe: the ML-KEM half protects the secret.
func Classify(text string) (string, Risk) {
	t := norm(text)
	for _, r := range rules {
		if strings.Contains(t, r.needle) {
			return r.name, r.risk
		}
	}
	return text, Unknown
}

// ClassifySuite rates a TLS cipher suite's bulk cipher and MAC, and flags
// static-RSA key exchange. Group and certificate findings are reported separately.
func ClassifySuite(name string) Risk {
	bulk := name
	if i := strings.Index(name, "_WITH_"); i >= 0 {
		bulk = name[i+6:]
	}
	switch {
	// Static-RSA key exchange has no forward secrecy: recorded traffic is
	// decryptable once RSA breaks (harvest-now-decrypt-later).
	case strings.HasPrefix(name, "TLS_RSA_WITH_"),
		strings.Contains(bulk, "3DES"), strings.Contains(bulk, "RC4"), strings.Contains(bulk, "NULL"),
		strings.Contains(bulk, "CBC"), strings.HasSuffix(bulk, "_SHA"), strings.HasSuffix(bulk, "MD5"):
		return Weakened
	}
	return Safe
}

func Recommend(category string, risk Risk) string {
	if risk == Safe {
		return ""
	}
	switch category {
	case "key-exchange":
		return "Enable hybrid X25519MLKEM768 (or ML-KEM-768) key exchange."
	case "signature", "public-key":
		return "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); inventory CA dependencies."
	case "protocol":
		return "Disable protocol versions older than TLS 1.2."
	case "cipher", "hash":
		return "Replace with AES-256-GCM / SHA-256 or stronger."
	}
	return "Review for PQC migration."
}
