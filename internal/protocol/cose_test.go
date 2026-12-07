package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// cborBytes returns a CBOR byte string
func cborBytes(b []byte) []byte {
	var head []byte
	switch {
	case len(b) < 24:
		head = []byte{0x40 | byte(len(b))}
	case len(b) < 256:
		head = []byte{0x58, byte(len(b))}
	default:
		head = binary.BigEndian.AppendUint16([]byte{0x59}, uint16(len(b)))
	}
	return append(head, b...)
}

// ec2Key returns a COSE key for these values: key type, algorithm, curve, x and y
func ec2Key(keyType, algorithm, curve byte, x, y []byte) []byte {
	key := []byte{0xA5, 0x01, keyType, 0x03, algorithm, 0x20, curve, 0x21}
	key = append(key, cborBytes(x)...)
	key = append(key, 0x22)
	key = append(key, cborBytes(y)...)
	return key
}

// verify returns true if the signature was made over data by the private key of this public key
func verify(key *ecdsa.PublicKey, data, signature []byte) bool {
	hash := sha256.Sum256(data)
	return ecdsa.VerifyASN1(key, hash[:], signature)
}

// TestES256 tests an ECDSA key is read and verifies only signatures made by its private key over the data
func TestES256(t *testing.T) {
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x := private.X.FillBytes(make([]byte, 32))
	y := private.Y.FillBytes(make([]byte, 32))

	key, err := parsePublicKey(ec2Key(0x02, 0x26, 0x01, x, y))
	if err != nil {
		t.Fatalf("protocol: key not read:%v", err)
	}

	data := []byte("the data signed")
	hash := sha256.Sum256(data)
	signature, _ := ecdsa.SignASN1(rand.Reader, private, hash[:])
	if !verify(key, data, signature) {
		t.Errorf("protocol: signature refused")
	}
	if verify(key, []byte("other data"), signature) {
		t.Errorf("protocol: signature accepted for other data")
	}
	if verify(key, data, nil) || verify(key, data, []byte{}) || verify(key, data, signature[:len(signature)-1]) {
		t.Errorf("protocol: empty or short signature accepted")
	}
	changed := append([]byte{}, signature...)
	changed[len(changed)-1] ^= 0x01
	if verify(key, data, changed) {
		t.Errorf("protocol: changed signature accepted")
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signature, _ = ecdsa.SignASN1(rand.Reader, other, hash[:])
	if verify(key, data, signature) {
		t.Errorf("protocol: signature of another key accepted")
	}
}

// TestPublicKeyRefused tests keys which are malformed, weak or of other kinds are refused
func TestPublicKeyRefused(t *testing.T) {
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x := private.X.FillBytes(make([]byte, 32))
	y := private.Y.FillBytes(make([]byte, 32))
	valid := ec2Key(0x02, 0x26, 0x01, x, y)

	// A point which is not on the curve
	offCurve := append([]byte{}, y...)
	offCurve[31] ^= 0x01

	tests := map[string][]byte{
		"empty":           {},
		"not a map":       {0x01},
		"empty map":       {0xA0},
		"data after key":  append(append([]byte{}, valid...), 0x00),
		"short key":       valid[:len(valid)-1],
		"okp key type":    ec2Key(0x01, 0x26, 0x01, x, y),
		"es384 algorithm": ec2Key(0x02, 0x38, 0x01, x, y),
		"eddsa algorithm": ec2Key(0x02, 0x27, 0x01, x, y),
		"p-384 curve":     ec2Key(0x02, 0x26, 0x02, x, y),
		"short x":         ec2Key(0x02, 0x26, 0x01, x[:31], y),
		"long y":          ec2Key(0x02, 0x26, 0x01, x, append([]byte{0}, y...)),
		"no y":            ec2Key(0x02, 0x26, 0x01, x, nil),
		"point off curve": ec2Key(0x02, 0x26, 0x01, x, offCurve),
		"point at zero":   ec2Key(0x02, 0x26, 0x01, make([]byte, 32), make([]byte, 32)),
	}
	for name, data := range tests {
		key, err := parsePublicKey(data)
		if err == nil || key != nil {
			t.Errorf("protocol: key accepted for:%s", name)
		}
	}

	_, err := parsePublicKey(valid)
	if err != nil {
		t.Errorf("protocol: valid key refused:%s", err)
	}
}
