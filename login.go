package passkey

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/kennygrant/passkey/internal/protocol"
)

// UserHandler finds the user who owns the passkey with this id and the user handle stored with it
type UserHandler func(rawID, userHandle []byte) (user User, err error)

// StartLogin returns the options to send to the browser, which name no passkeys, and the session to keep
func (s *Site) StartLogin() (*LoginOptions, *SessionData, error) {
	challenge, err := protocol.CreateChallenge()
	if err != nil {
		return nil, nil, err
	}

	assertion := &LoginOptions{
		Response: protocol.PublicKeyCredentialRequestOptions{
			Challenge:        challenge,
			Timeout:          int(s.timeout().Milliseconds()),
			RelyingPartyID:   s.config.Domain,
			UserVerification: protocol.Required,
		},
	}

	session := &SessionData{
		Challenge:      challenge.String(),
		RelyingPartyID: s.config.Domain,
		Expires:        time.Now().Add(s.timeout()),
	}

	return assertion, session, nil
}

// CheckLogin checks the json the browser sent for a login is for the session challenge, from our origin,
// signed for our domain by the stored key of the passkey with the user verified, and returns the user the
// handler finds and the passkey, with its sign count updated to store.
func (s *Site) CheckLogin(handler UserHandler, session SessionData, response []byte) (User, *Credential, error) {
	if handler == nil {
		return nil, nil, errors.New("passkey: no handler to find the user")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, nil, err
	}

	// The session must be one started for a login, which names no user
	if len(session.UserID) != 0 {
		return nil, nil, errors.New("passkey: the session was started to make a passkey, not to log in")
	}

	err = session.check(s.config)
	if err != nil {
		return nil, nil, err
	}

	if len(parsed.UserHandle) == 0 {
		return nil, nil, errors.New("passkey: the device sent no user handle")
	}

	user, err := handler(parsed.RawID, parsed.UserHandle)
	if err != nil {
		return nil, nil, fmt.Errorf("passkey: no user found for this passkey: %w", err)
	}
	if user == nil {
		return nil, nil, errors.New("passkey: no user found for this passkey")
	}
	if !bytes.Equal(user.PasskeyUserID(), parsed.UserHandle) {
		return nil, nil, errors.New("passkey: the user handle belongs to another user")
	}

	// The passkey must be one of those of the user
	var credential *Credential
	for _, c := range user.PasskeyCredentials() {
		if len(c.ID) != 0 && bytes.Equal(c.ID, parsed.RawID) {
			found := c
			credential = &found
			break
		}
	}
	if credential == nil {
		return nil, nil, errors.New("passkey: the passkey is not one of the user's")
	}

	err = parsed.ClientData.Verify(session.Challenge, protocol.AssertCeremony, s.config.Origins)
	if err != nil {
		return nil, nil, err
	}

	authData := parsed.AuthData
	err = authData.Verify(s.config.Domain)
	if err != nil {
		return nil, nil, err
	}

	err = parsed.VerifySignature(credential.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	// A device which counts its signatures must count up, or the passkey may have been copied
	if authData.Counter <= credential.SignCount && (authData.Counter != 0 || credential.SignCount != 0) {
		return nil, nil, errors.New("passkey: the signature count did not go up, so the passkey may have been copied")
	}
	credential.SignCount = authData.Counter

	return user, credential, nil
}
