package model

import "testing"

func TestClassify(t *testing.T) {
	cases := map[string]Risk{
		"X25519MLKEM768": Safe, "ML-DSA-65": Safe, "ECDHE-RSA": Vulnerable,
		"CurveP256": Vulnerable, "SHA-1": Weakened, "banana": Unknown,
	}
	for in, want := range cases {
		if _, got := Classify(in); got != want {
			t.Errorf("Classify(%q)=%s want %s", in, got, want)
		}
	}
}

func TestClassifySuite(t *testing.T) {
	if ClassifySuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA") != Weakened {
		t.Error("CBC-SHA should be weakened")
	}
	if ClassifySuite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") != Safe {
		t.Error("GCM should be safe")
	}
}
