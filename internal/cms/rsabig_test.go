package cms

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

// The big-integer fallback must agree with crypto/rsa on keys crypto/rsa accepts: valid
// signatures verify, and any changed byte of signature or digest fails.
func TestBigRSAAgreesWithCryptoRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := &key.PublicKey
	for _, h := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		d := hashOf(h, []byte("signed bytes"))
		v15, _ := rsa.SignPKCS1v15(rand.Reader, key, h, d)
		if err := verifyPKCS1v15Big(pub, h, d, v15); err != nil {
			t.Errorf("%v PKCS#1 v1.5: %v", h, err)
		}
		pss, _ := rsa.SignPSS(rand.Reader, key, h, d, &rsa.PSSOptions{SaltLength: h.Size(), Hash: h})
		if err := verifyPSSBig(pub, h, d, pss, h.Size()); err != nil {
			t.Errorf("%v PSS: %v", h, err)
		}
		for i := 0; i < len(v15); i += 37 {
			bad := append([]byte{}, v15...)
			bad[i] ^= 1
			if verifyPKCS1v15Big(pub, h, d, bad) == nil {
				t.Errorf("%v PKCS#1 v1.5: byte %d changed and it still verifies", h, i)
			}
			bad = append([]byte{}, pss...)
			bad[i] ^= 1
			if verifyPSSBig(pub, h, d, bad, h.Size()) == nil {
				t.Errorf("%v PSS: byte %d changed and it still verifies", h, i)
			}
		}
		d2 := append([]byte{}, d...)
		d2[0] ^= 1
		if verifyPKCS1v15Big(pub, h, d2, v15) == nil || verifyPSSBig(pub, h, d2, pss, h.Size()) == nil {
			t.Errorf("%v: another digest verifies", h)
		}
		if verifyPSSBig(pub, h, d, pss, h.Size()+1) == nil {
			t.Errorf("%v PSS: wrong salt length verifies", h)
		}
	}
}
