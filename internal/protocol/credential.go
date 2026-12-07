package protocol

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// ParsedCredentialCreationData is a browser's answer to a request to make a passkey
type ParsedCredentialCreationData struct {
	RawID      []byte              // The id of the passkey
	ClientData CollectedClientData // What the browser reports about the page which asked
	AuthData   AuthenticatorData   // The data from the device, which holds the new passkey
	Transports []string            // The ways the browser says the device can be reached
}

// ParsedCredentialAssertionData is a browser's answer to a request to log in with a passkey
type ParsedCredentialAssertionData struct {
	RawID      []byte              // The id of the passkey
	ClientData CollectedClientData // What the browser reports about the page which asked
	AuthData   AuthenticatorData   // The data the device signed
	UserHandle []byte              // The user handle stored on the device with the passkey

	// The signature is over the authenticator data followed by a hash of the client data, as they were sent
	Signature            []byte
	RawClientDataJSON    []byte
	RawAuthenticatorData []byte
}

// credentialJSON is the json a browser sends for a new passkey or a login
type credentialJSON struct {
	ID       string           `json:"id"`
	RawID    URLEncodedBase64 `json:"rawId"`
	Type     string           `json:"type"`
	Response struct {
		ClientDataJSON    URLEncodedBase64 `json:"clientDataJSON"`
		AttestationObject URLEncodedBase64 `json:"attestationObject"`
		Transports        []string         `json:"transports"`
		AuthenticatorData URLEncodedBase64 `json:"authenticatorData"`
		Signature         URLEncodedBase64 `json:"signature"`
		UserHandle        URLEncodedBase64 `json:"userHandle"`
	} `json:"response"`
}

// parseCredential reads the json a browser sends, and checks the id and type of the credential
func parseCredential(data []byte) (*credentialJSON, error) {
	credential := &credentialJSON{}
	err := json.Unmarshal(data, credential)
	if err != nil {
		return nil, fmt.Errorf("passkey: credential json: %w", err)
	}

	if credential.ID == "" || len(credential.RawID) == 0 {
		return nil, errors.New("passkey: the credential has no id")
	}
	if len(credential.RawID) > MaxCredentialIDLength {
		return nil, errors.New("passkey: the credential id is too long")
	}
	if credential.ID != base64.RawURLEncoding.EncodeToString(credential.RawID) {
		return nil, errors.New("passkey: the credential id and raw id differ")
	}
	if credential.Type != PublicKeyCredentialType {
		return nil, errors.New("passkey: the credential type is not public-key")
	}

	return credential, nil
}

// ParseCredentialCreationResponseBytes reads the json a browser sends after a device makes a passkey
func ParseCredentialCreationResponseBytes(data []byte) (*ParsedCredentialCreationData, error) {
	credential, err := parseCredential(data)
	if err != nil {
		return nil, err
	}
	if len(credential.Response.ClientDataJSON) == 0 || len(credential.Response.AttestationObject) == 0 {
		return nil, errors.New("passkey: the registration lacks client data or an attestation object")
	}

	parsed := &ParsedCredentialCreationData{
		RawID:      credential.RawID,
		Transports: credential.Response.Transports,
	}
	parsed.ClientData, err = parseClientData(credential.Response.ClientDataJSON)
	if err != nil {
		return nil, err
	}

	// The attestation is a CBOR map of a format, a statement (never checked) and the data from the device
	value, err := cborDecodeAll(credential.Response.AttestationObject)
	if err != nil {
		return nil, fmt.Errorf("passkey: attestation object: %w", err)
	}
	attestation, _ := value.(map[any]any)
	_, hasFormat := attestation["fmt"].(string)
	_, hasStatement := attestation["attStmt"].(map[any]any)
	authData, hasAuthData := attestation["authData"].([]byte)
	if !hasFormat || !hasStatement || !hasAuthData {
		return nil, errors.New("passkey: the attestation object lacks its format, statement or data")
	}

	err = parsed.AuthData.Unmarshal(authData)
	if err != nil {
		return nil, err
	}

	return parsed, nil
}

// ParseCredentialRequestResponseBytes reads the json a browser sends after a device signs a login
func ParseCredentialRequestResponseBytes(data []byte) (*ParsedCredentialAssertionData, error) {
	credential, err := parseCredential(data)
	if err != nil {
		return nil, err
	}
	if len(credential.Response.ClientDataJSON) == 0 || len(credential.Response.AuthenticatorData) == 0 || len(credential.Response.Signature) == 0 {
		return nil, errors.New("passkey: the login lacks client data, authenticator data or a signature")
	}

	parsed := &ParsedCredentialAssertionData{
		RawID:                credential.RawID,
		UserHandle:           credential.Response.UserHandle,
		Signature:            credential.Response.Signature,
		RawClientDataJSON:    credential.Response.ClientDataJSON,
		RawAuthenticatorData: credential.Response.AuthenticatorData,
	}
	parsed.ClientData, err = parseClientData(credential.Response.ClientDataJSON)
	if err != nil {
		return nil, err
	}
	err = parsed.AuthData.Unmarshal(credential.Response.AuthenticatorData)
	if err != nil {
		return nil, err
	}

	return parsed, nil
}
