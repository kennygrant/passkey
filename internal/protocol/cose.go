// The ES256 public keys sent by passkey devices, and the signatures made with them

package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
)

// COSEAlgorithmIdentifier is the number which names a signature algorithm
type COSEAlgorithmIdentifier int

// AlgES256 is ECDSA on the P-256 curve with SHA-256, the only signature algorithm accepted
const AlgES256 COSEAlgorithmIdentifier = -7

// The entries of a key, and the values we accept for them
const (
	labelKeyType   = 1
	labelAlgorithm = 3
	labelCurve     = -1
	labelX         = -2
	labelY         = -3

	keyTypeEC2 = 2
	curveP256  = 1
)

// parsePublicKey reads the public key of a passkey, as sent by a device and as we store it
func parsePublicKey(data []byte) (*ecdsa.PublicKey, error) {
	value, err := cborDecodeAll(data)
	entries, isMap := value.(map[any]any)
	if err != nil || !isMap {
		return nil, errors.New("passkey: the public key is not a cbor map")
	}

	keyType, _ := entries[int64(labelKeyType)].(int64)
	algorithm, _ := entries[int64(labelAlgorithm)].(int64)
	if keyType != keyTypeEC2 || COSEAlgorithmIdentifier(algorithm) != AlgES256 {
		return nil, errors.New("passkey: the public key is not an ES256 key")
	}

	curve, _ := entries[int64(labelCurve)].(int64)
	x, _ := entries[int64(labelX)].([]byte)
	y, _ := entries[int64(labelY)].([]byte)
	if curve != curveP256 || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("passkey: the public key is not a P-256 point")
	}

	// Parsing the point refuses those which are not on the curve
	point := append([]byte{0x04}, x...)
	point = append(point, y...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, errors.New("passkey: the public key is not on the P-256 curve")
	}
	return key, nil
}

// VerifyPublicKey returns an error unless data is a public key which signatures can be checked with
func VerifyPublicKey(data []byte) error {
	_, err := parsePublicKey(data)
	return err
}

// VerifySignature checks the device signed its data, followed by the hash of what the browser reported,
// with the private key of this public key
func (p *ParsedCredentialAssertionData) VerifySignature(publicKeyData []byte) error {
	key, err := parsePublicKey(publicKeyData)
	if err != nil {
		return err
	}
	clientDataHash := sha256.Sum256(p.RawClientDataJSON)
	signed := append(append([]byte{}, p.RawAuthenticatorData...), clientDataHash[:]...)
	hash := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(key, hash[:], p.Signature) {
		return errors.New("passkey: the signature is not valid")
	}
	return nil
}
