// Package passkey creates and verifies passkeys, with no dependencies and a small surface area.
//
// Call [Setup] once with your site's settings. Making a passkey and logging in then each take two
// requests. [StartRegistration] and [StartLogin] return options to send to the browser and a session to
// keep on the server. [CheckRegistration] and [CheckLogin] check the browser's answer against that session.
//
// An app serving more than one site can call [New] for each instead, and use the methods of the same names.
//
// Only the essentials of the WebAuthn standard are supported:
//   - Logins are discoverable: the device offers the user's passkeys, with no username asked for first
//   - Synced passkeys and device-bound ones such as security keys both work
//   - The device verifies the user every time, by biometric or PIN
//   - Only the modern ES256 algorithm is accepted, which all current devices support
//   - Attestation is neither asked for nor checked, so you can't limit which devices are allowed
//   - Extensions such as PRF are not supported
//   - Pages embedded in another website are always refused
//   - Origins must exactly match those in the config, in lowercase without a path
//   - The user handle sent at login must be that of the user found for the passkey
//   - A passkey whose sign count does not go up is refused, as it may have been copied
package passkey

import (
	"errors"
	"time"

	"github.com/kennygrant/passkey/internal/protocol"
)

// RegistrationOptions are the options for a new passkey, returned by StartRegistration to send to the
// browser as json
type RegistrationOptions = protocol.CredentialCreation

// LoginOptions are the options for a login, returned by StartLogin to send to the browser as json
type LoginOptions = protocol.CredentialAssertion

// Config is the settings for one site
type Config struct {
	Domain   string        // The domain passkeys are bound to: the relying party id in the WebAuthn spec
	SiteName string        // The name of the site shown by devices: the relying party name
	Origins  []string      // The origins of the pages which may make and use passkeys, as scheme://host[:port]
	Timeout  time.Duration // The time a device has to answer, after which its answer is refused: 5 minutes if not set
}

// Site creates and verifies passkeys for one site
type Site struct {
	config *Config
}

// Default is the Site used by the package functions, set by Setup
var Default *Site

// Setup sets Default to a Site for this config, or returns an error if the config is not complete
func Setup(config *Config) error {
	site, err := New(config)
	if err != nil {
		return err
	}
	Default = site
	return nil
}

// StartRegistration calls Default.StartRegistration
func StartRegistration(user User) (*RegistrationOptions, *SessionData, error) {
	return Default.StartRegistration(user)
}

// CheckRegistration calls Default.CheckRegistration
func CheckRegistration(user User, session SessionData, response []byte) (*Credential, error) {
	return Default.CheckRegistration(user, session, response)
}

// StartLogin calls Default.StartLogin
func StartLogin() (*LoginOptions, *SessionData, error) {
	return Default.StartLogin()
}

// CheckLogin calls Default.CheckLogin
func CheckLogin(handler UserHandler, session SessionData, response []byte) (User, *Credential, error) {
	return Default.CheckLogin(handler, session, response)
}

// New returns a Site for this config, or an error if the config is not complete. Most apps call Setup instead.
func New(config *Config) (*Site, error) {
	if config == nil {
		return nil, errors.New("passkey: no config")
	}
	if config.Domain == "" {
		return nil, errors.New("passkey: no domain in config")
	}
	if config.SiteName == "" {
		return nil, errors.New("passkey: no site name in config")
	}
	if len(config.Origins) == 0 {
		return nil, errors.New("passkey: no origins in config")
	}
	for _, origin := range config.Origins {
		if origin == "" {
			return nil, errors.New("passkey: empty origin in config")
		}
	}
	return &Site{config: config}, nil
}

// timeout returns the time a device has to answer: the config's, or 5 minutes if it sets none
func (s *Site) timeout() time.Duration {
	if s.config.Timeout <= 0 {
		return 5 * time.Minute
	}
	return s.config.Timeout
}

// User is a user who may hold passkeys
type User interface {
	// PasskeyUserID returns the user handle stored on devices with each of the user's passkeys (not the id of a
	// passkey), at most 64 bytes with no personal details
	PasskeyUserID() []byte

	// PasskeyName returns the account name devices show for the user
	PasskeyName() string

	// PasskeyDisplayName returns the name of the person devices show for the user
	PasskeyDisplayName() string

	// PasskeyCredentials returns the passkeys of the user
	PasskeyCredentials() []Credential
}

// SessionData must be kept between asking a device and checking its answer, where the browser cannot change it
type SessionData struct {
	Challenge      string    `json:"challenge"`
	RelyingPartyID string    `json:"rpId"`
	UserID         []byte    `json:"user_id,omitempty"` // Set only when making a passkey
	Expires        time.Time `json:"expires"`
}

// check returns an error if the session is not for this site, or has expired
func (s *SessionData) check(config *Config) error {
	if s.Challenge == "" {
		return errors.New("passkey: the session holds no challenge")
	}
	if s.RelyingPartyID != config.Domain {
		return errors.New("passkey: the session belongs to another site")
	}
	if s.Expires.Before(time.Now()) {
		return errors.New("passkey: the session has run out of time")
	}
	return nil
}

// Credential is a passkey as we store it
type Credential struct {
	ID         []byte   // Chosen by the device and sent back at each login, unique to this passkey; use it to find the passkey
	PublicKey  []byte   // As the device encoded it
	Transports []string // The ways the device can be reached
	ProviderID []byte   // The AAGUID: the password manager or model of security key holding the passkey, to label it; all zero if unknown
	SignCount  uint32   // The number of signatures the passkey has made, always 0 for synced passkeys
}

// credentialParameters returns the only algorithm asked for
func credentialParameters() []protocol.CredentialParameter {
	return []protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: protocol.AlgES256},
	}
}
