package cms

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
)

// Go's crypto/rsa refuses public exponents above 2^31-1, and SHA-3 in PKCS#1 v1.5. Some cards
// have keys with larger exponents, and some signers use SHA-3; both are valid RSA, so for those
// alone the public operation and padding check are done here, as RFC 8017 8.2.2 and 8.1.2 say.

func goRefused(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "public exponent") || strings.Contains(err.Error(), "unsupported hash"))
}

// rsaPublic computes sig^e mod n, as k bytes. It fails if sig is not less than n.
func rsaPublic(k *rsa.PublicKey, sig []byte) ([]byte, error) {
	size := (k.N.BitLen() + 7) / 8
	if len(sig) != size {
		return nil, errors.New("signature length differs from the modulus length")
	}
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(k.N) >= 0 {
		return nil, errors.New("signature representative out of range")
	}
	m := new(big.Int).Exp(s, big.NewInt(int64(k.E)), k.N)
	return m.FillBytes(make([]byte, size)), nil
}

var hashOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1:     {1, 3, 14, 3, 2, 26},
	crypto.SHA224:   {2, 16, 840, 1, 101, 3, 4, 2, 4},
	crypto.SHA256:   {2, 16, 840, 1, 101, 3, 4, 2, 1},
	crypto.SHA384:   {2, 16, 840, 1, 101, 3, 4, 2, 2},
	crypto.SHA512:   {2, 16, 840, 1, 101, 3, 4, 2, 3},
	crypto.SHA3_224: {2, 16, 840, 1, 101, 3, 4, 2, 7},
	crypto.SHA3_256: {2, 16, 840, 1, 101, 3, 4, 2, 8},
	crypto.SHA3_384: {2, 16, 840, 1, 101, 3, 4, 2, 9},
	crypto.SHA3_512: {2, 16, 840, 1, 101, 3, 4, 2, 10},
}

// verifyPKCS1v15Big checks an EMSA-PKCS1-v1_5 signature: the whole encoded message must be
// exactly 00 01 FF..FF 00 DigestInfo, with the DigestInfo in DER and NULL parameters.
func verifyPKCS1v15Big(k *rsa.PublicKey, h crypto.Hash, digest, sig []byte) error {
	em, err := rsaPublic(k, sig)
	if err != nil {
		return err
	}
	oid, ok := hashOIDs[h]
	if !ok {
		return errors.New("no DigestInfo for this hash")
	}
	type algID struct {
		OID    asn1.ObjectIdentifier
		Params asn1.RawValue
	}
	di, err := asn1.Marshal(struct {
		Alg    algID
		Digest []byte
	}{algID{oid, asn1.NullRawValue}, digest})
	if err != nil {
		return err
	}
	if len(em) < len(di)+11 {
		return errors.New("modulus too short for the digest")
	}
	want := make([]byte, len(em))
	want[1] = 1
	for i := 2; i < len(em)-len(di)-1; i++ {
		want[i] = 0xff
	}
	copy(want[len(em)-len(di):], di)
	if !bytes.Equal(em, want) {
		return errors.New("verification error")
	}
	return nil
}

// verifyPSSBig checks an EMSA-PSS signature with MGF1 over the same hash and salt length
// sLen.
func verifyPSSBig(k *rsa.PublicKey, h crypto.Hash, mHash, sig []byte, sLen int) error {
	m, err := rsaPublic(k, sig)
	if err != nil {
		return err
	}
	emBits := k.N.BitLen() - 1
	emLen := (emBits + 7) / 8
	// m has the modulus's byte length; the encoded message is its last emLen bytes, and any
	// byte before them must be zero.
	for _, b := range m[:len(m)-emLen] {
		if b != 0 {
			return errors.New("verification error")
		}
	}
	em := m[len(m)-emLen:]
	hLen := h.Size()
	if emLen < hLen+sLen+2 || em[emLen-1] != 0xbc {
		return errors.New("verification error")
	}
	db := append([]byte{}, em[:emLen-hLen-1]...)
	hp := em[emLen-hLen-1 : emLen-1]
	zeroBits := uint(8*emLen - emBits)
	if db[0]&^(0xff>>zeroBits) != 0 {
		return errors.New("verification error")
	}
	mask := mgf1(h, hp, len(db))
	for i := range db {
		db[i] ^= mask[i]
	}
	db[0] &= 0xff >> zeroBits
	ps := emLen - hLen - sLen - 2
	for _, b := range db[:ps] {
		if b != 0 {
			return errors.New("verification error")
		}
	}
	if db[ps] != 1 {
		return errors.New("verification error")
	}
	salt := db[len(db)-sLen:]
	w := h.New()
	w.Write(make([]byte, 8))
	w.Write(mHash)
	w.Write(salt)
	if !bytes.Equal(w.Sum(nil), hp) {
		return errors.New("verification error")
	}
	return nil
}

func mgf1(h crypto.Hash, seed []byte, n int) []byte {
	var out []byte
	for c := uint32(0); len(out) < n; c++ {
		w := h.New()
		w.Write(seed)
		w.Write([]byte{byte(c >> 24), byte(c >> 16), byte(c >> 8), byte(c)})
		out = w.Sum(out)
	}
	return out[:n]
}
