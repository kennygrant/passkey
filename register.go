package passkey

import (
	"bytes"
	"errors"
	"time"

	"github.com/kennygrant/passkey/internal/protocol"
)

// StartRegistration returns the options to send to the browser for a new passkey, and the session to keep
func (s *Site) StartRegistration(user User) (*RegistrationOptions, *SessionData, error) {
	// Devices store a user handle of at most 64 bytes
	userID := user.PasskeyUserID()
	if len(userID) == 0 || len(userID) > 64 {
		return nil, nil, errors.New("passkey: a user handle must hold 1 to 64 bytes")
	}

	challenge, err := protocol.CreateChallenge()
	if err != nil {
		return nil, nil, err
	}

	// The passkeys the user already has are named, so that a device holding one does not make another
	var exclude []protocol.CredentialDescriptor
	for _, c := range user.PasskeyCredentials() {
		exclude = append(exclude, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: c.ID,
			Transport:    c.Transports,
		})
	}

	creation := &RegistrationOptions{
		Response: protocol.PublicKeyCredentialCreationOptions{
			RelyingParty: protocol.RelyingPartyEntity{Name: s.config.SiteName, ID: s.config.Domain},
			User: protocol.UserEntity{
				Name:        user.PasskeyName(),
				DisplayName: user.PasskeyDisplayName(),
				ID:          userID,
			},
			Challenge:             challenge,
			Parameters:            credentialParameters(),
			Timeout:               int(s.timeout().Milliseconds()),
			CredentialExcludeList: exclude,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				RequireResidentKey: true,
				ResidentKey:        protocol.Required,
				UserVerification:   protocol.Required,
			},
			Attestation: protocol.AttestationNone,
		},
	}

	session := &SessionData{
		Challenge:      challenge.String(),
		RelyingPartyID: s.config.Domain,
		UserID:         userID,
		Expires:        time.Now().Add(s.timeout()),
	}

	return creation, session, nil
}

// CheckRegistration checks the json the browser sent for a new passkey against the session, our origin and
// domain and the user, and returns the passkey to store.
func (s *Site) CheckRegistration(user User, session SessionData, response []byte) (*Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, err
	}

	if len(session.UserID) == 0 || !bytes.Equal(user.PasskeyUserID(), session.UserID) {
		return nil, errors.New("passkey: the session was started for a different user")
	}

	err = session.check(s.config)
	if err != nil {
		return nil, err
	}

	err = parsed.ClientData.Verify(session.Challenge, protocol.CreateCeremony, s.config.Origins)
	if err != nil {
		return nil, err
	}

	authData := parsed.AuthData
	err = authData.Verify(s.config.Domain)
	if err != nil {
		return nil, err
	}

	// The device must report the new passkey, under the id the browser gave for it
	if !authData.Flags.Has(protocol.FlagAttestedCredentialData) || len(authData.AttData.CredentialID) == 0 {
		return nil, errors.New("passkey: the device reported no new passkey")
	}
	if !bytes.Equal(authData.AttData.CredentialID, parsed.RawID) {
		return nil, errors.New("passkey: the passkey id differs from the one the device reported")
	}

	// The public key must be one we can verify
	err = protocol.VerifyPublicKey(authData.AttData.CredentialPublicKey)
	if err != nil {
		return nil, err
	}

	return &Credential{
		ID:         authData.AttData.CredentialID,
		PublicKey:  authData.AttData.CredentialPublicKey,
		Transports: parsed.Transports,
		ProviderID: authData.AttData.AAGUID,
		SignCount:  authData.Counter,
	}, nil
}
