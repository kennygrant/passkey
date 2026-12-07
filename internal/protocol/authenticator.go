package protocol

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// MaxCredentialIDLength is the longest id a device may give a passkey
const MaxCredentialIDLength = 1023

// minAuthDataLength is the length of the domain hash, flags and counter which start all authenticator data
const minAuthDataLength = 37

// The types the browser reports for a request to make a passkey or to log in with one
const (
	CreateCeremony = "webauthn.create"
	AssertCeremony = "webauthn.get"
)

// CollectedClientData is what the browser reports about the page which asked, the device signs a hash of it
type CollectedClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`   // As unpadded base64url text
	Origin      string `json:"origin"`      // The scheme, host and port of the page
	TopOrigin   string `json:"topOrigin"`   // Set where the page is embedded in another site
	CrossOrigin bool   `json:"crossOrigin"` // True where the page is embedded in another origin
}

func parseClientData(data []byte) (CollectedClientData, error) {
	var clientData CollectedClientData
	err := json.Unmarshal(data, &clientData)
	if err != nil {
		return clientData, fmt.Errorf("passkey: client data json: %w", err)
	}
	return clientData, nil
}

// Verify checks the browser answered this request and challenge on one of our origins, embedded pages are refused
func (c *CollectedClientData) Verify(challenge string, ceremony string, origins []string) error {
	if c.Type != ceremony {
		return fmt.Errorf("passkey: the browser ran %q, not %q", c.Type, ceremony)
	}

	if challenge == "" || subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(challenge)) != 1 {
		return errors.New("passkey: the challenge is not the one sent")
	}

	if c.CrossOrigin || c.TopOrigin != "" {
		return errors.New("passkey: the page was embedded in another site")
	}

	for _, origin := range origins {
		if origin != "" && c.Origin == origin {
			return nil
		}
	}
	return fmt.Errorf("passkey: the origin %q is not allowed", c.Origin)
}

// AuthenticatorFlags are the flags a device sets in the data it signs
type AuthenticatorFlags byte

const (
	FlagUserPresent            AuthenticatorFlags = 0x01 // Someone touched or confirmed on the device
	FlagUserVerified           AuthenticatorFlags = 0x04 // The device checked who they were
	FlagBackupEligible         AuthenticatorFlags = 0x08 // The passkey may be synced to other devices
	FlagBackupState            AuthenticatorFlags = 0x10 // The passkey is synced now
	FlagAttestedCredentialData AuthenticatorFlags = 0x40 // The data holds a new passkey
	FlagHasExtensions          AuthenticatorFlags = 0x80 // The data ends with extension data
)

// Has returns true if this flag is set
func (f AuthenticatorFlags) Has(flag AuthenticatorFlags) bool {
	return f&flag != 0
}

// AttestedCredentialData is a new passkey as reported by the device which made it
type AttestedCredentialData struct {
	AAGUID              []byte // The make and model of the device, all zero where it does not say
	CredentialID        []byte
	CredentialPublicKey []byte // As the device encoded it
}

// AuthenticatorData is the data a device signs when it makes or uses a passkey
type AuthenticatorData struct {
	RPIDHash []byte // The SHA-256 hash of the domain the device believes it is on
	Flags    AuthenticatorFlags
	Counter  uint32                 // The number of signatures made, always 0 for synced passkeys
	AttData  AttestedCredentialData // Set only when a passkey is made
}

// Unmarshal reads the data a device signs. Data with anything unexpected after it is refused.
func (a *AuthenticatorData) Unmarshal(raw []byte) error {
	if len(raw) < minAuthDataLength {
		return errors.New("passkey: authenticator data is shorter than 37 bytes")
	}

	a.RPIDHash = append([]byte{}, raw[:32]...)
	a.Flags = AuthenticatorFlags(raw[32])
	a.Counter = binary.BigEndian.Uint32(raw[33:37])
	rest := raw[minAuthDataLength:]

	if a.Flags.Has(FlagAttestedCredentialData) {
		// The model of the device, then the length of the id, the id and the public key
		if len(rest) < 18 {
			return errors.New("passkey: the new passkey data is cut short")
		}
		a.AttData.AAGUID = append([]byte{}, rest[:16]...)
		idLength := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if idLength == 0 || idLength > MaxCredentialIDLength || idLength > len(rest) {
			return errors.New("passkey: the passkey id length is out of range")
		}
		a.AttData.CredentialID = append([]byte{}, rest[:idLength]...)
		rest = rest[idLength:]

		// The public key is one CBOR value, read here only to find where it ends
		_, after, err := cborDecode(rest)
		if err != nil {
			return errors.New("passkey: the passkey public key is not valid cbor")
		}
		a.AttData.CredentialPublicKey = append([]byte{}, rest[:len(rest)-len(after)]...)
		rest = after
	}

	if a.Flags.Has(FlagHasExtensions) {
		// The extensions are one CBOR map, which must end the data
		value, after, err := cborDecode(rest)
		_, isMap := value.(map[any]any)
		if err != nil || !isMap {
			return errors.New("passkey: the extensions are not a cbor map")
		}
		rest = after
	}

	if len(rest) != 0 {
		return errors.New("passkey: authenticator data has extra bytes at the end")
	}
	return nil
}

// Verify checks the device signed for our domain, with the user present and verified
func (a *AuthenticatorData) Verify(rpID string) error {
	rpIDHash := sha256.Sum256([]byte(rpID))
	if rpID == "" || subtle.ConstantTimeCompare(a.RPIDHash, rpIDHash[:]) != 1 {
		return errors.New("passkey: the device signed for another domain")
	}

	if !a.Flags.Has(FlagUserPresent) {
		return errors.New("passkey: the device saw no user present")
	}

	if !a.Flags.Has(FlagUserVerified) {
		return errors.New("passkey: the device did not verify the user")
	}

	// A passkey cannot be synced unless it may be synced
	if a.Flags.Has(FlagBackupState) && !a.Flags.Has(FlagBackupEligible) {
		return errors.New("passkey: the device says the passkey is synced, but it may not be synced")
	}

	return nil
}
