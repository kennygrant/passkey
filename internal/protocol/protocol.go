// Package protocol holds the data sent to and from passkey devices, and the checks made on it
package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

// ChallengeLength is the number of random bytes in a challenge
const ChallengeLength = 32

// The values sent in options
const (
	PublicKeyCredentialType = "public-key"
	Required                = "required"
	AttestationNone         = "none"
)

// URLEncodedBase64 is bytes sent as unpadded base64url text in json
type URLEncodedBase64 []byte

func (b URLEncodedBase64) String() string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (b URLEncodedBase64) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	return []byte(`"` + b.String() + `"`), nil
}

// UnmarshalJSON accepts base64url text with or without padding
func (b *URLEncodedBase64) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errors.New("protocol: base64url text expected")
	}
	text := strings.TrimRight(string(data[1:len(data)-1]), "=")
	decoded, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return err
	}
	*b = decoded
	return nil
}

// CreateChallenge returns a new random challenge
func CreateChallenge() (URLEncodedBase64, error) {
	challenge := make([]byte, ChallengeLength)
	_, err := rand.Read(challenge)
	if err != nil {
		return nil, err
	}
	return challenge, nil
}

// CredentialCreation is the json sent to a browser to ask a device for a new passkey
type CredentialCreation struct {
	Response PublicKeyCredentialCreationOptions `json:"publicKey"`
}

// CredentialAssertion is the json sent to a browser to ask a device to log in with a passkey
type CredentialAssertion struct {
	Response PublicKeyCredentialRequestOptions `json:"publicKey"`
}

// PublicKeyCredentialCreationOptions are the options for a new passkey
type PublicKeyCredentialCreationOptions struct {
	RelyingParty           RelyingPartyEntity     `json:"rp"`
	User                   UserEntity             `json:"user"`
	Challenge              URLEncodedBase64       `json:"challenge"`
	Parameters             []CredentialParameter  `json:"pubKeyCredParams"`
	Timeout                int                    `json:"timeout"`
	CredentialExcludeList  []CredentialDescriptor `json:"excludeCredentials,omitempty"`
	AuthenticatorSelection AuthenticatorSelection `json:"authenticatorSelection"`
	Attestation            string                 `json:"attestation"`
}

// PublicKeyCredentialRequestOptions are the options for a login with a passkey
type PublicKeyCredentialRequestOptions struct {
	Challenge        URLEncodedBase64 `json:"challenge"`
	Timeout          int              `json:"timeout"`
	RelyingPartyID   string           `json:"rpId"`
	UserVerification string           `json:"userVerification"`
}

// RelyingPartyEntity is the site a passkey is for, ID is the domain it is bound to
type RelyingPartyEntity struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// UserEntity is the user a passkey is for, ID is the user handle stored on the device
type UserEntity struct {
	Name        string           `json:"name"`
	DisplayName string           `json:"displayName"`
	ID          URLEncodedBase64 `json:"id"`
}

// CredentialDescriptor names a passkey to a device
type CredentialDescriptor struct {
	Type         string           `json:"type"`
	CredentialID URLEncodedBase64 `json:"id"`
	Transport    []string         `json:"transports,omitempty"`
}

// CredentialParameter is a kind of key and signature algorithm accepted for a new passkey
type CredentialParameter struct {
	Type      string                  `json:"type"`
	Algorithm COSEAlgorithmIdentifier `json:"alg"`
}

// AuthenticatorSelection says which kinds of passkey are wanted
type AuthenticatorSelection struct {
	RequireResidentKey bool   `json:"requireResidentKey"`
	ResidentKey        string `json:"residentKey"`
	UserVerification   string `json:"userVerification"`
}
