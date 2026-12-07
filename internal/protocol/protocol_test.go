package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// encode returns unpadded base64url text for bytes
func encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// testAuthData returns authenticator data for a domain with these flags, and a count of 5
func testAuthData(domain string, flags AuthenticatorFlags) []byte {
	hash := sha256.Sum256([]byte(domain))
	data := append([]byte{}, hash[:]...)
	data = append(data, byte(flags))
	return append(data, 0, 0, 0, 5)
}

// testAttestedData returns authenticator data which holds a new passkey with this id and public key
func testAttestedData(id, key []byte) []byte {
	data := testAuthData("example.com", FlagUserPresent|FlagUserVerified|FlagAttestedCredentialData)
	data = append(data, []byte("0123456789abcdef")...)
	data = append(data, byte(len(id)>>8), byte(len(id)))
	data = append(data, id...)
	return append(data, key...)
}

// TestURLEncodedBase64 tests bytes are sent as unpadded base64url text, and read with or without padding
func TestURLEncodedBase64(t *testing.T) {
	value := URLEncodedBase64{0xFB, 0xFF, 0xFE, 0x01}
	data, err := json.Marshal(value)
	if err != nil || string(data) != `"-__-AQ"` || value.String() != "-__-AQ" {
		t.Errorf("protocol: wrong json:%s err:%v", data, err)
	}

	for _, text := range []string{`"-__-AQ"`, `"-__-AQ=="`} {
		var read URLEncodedBase64
		err = json.Unmarshal([]byte(text), &read)
		if err != nil || !bytes.Equal(read, value) {
			t.Errorf("protocol: wrong bytes for:%s got:%v err:%v", text, read, err)
		}
	}

	var empty URLEncodedBase64
	err = json.Unmarshal([]byte(`""`), &empty)
	if err != nil || len(empty) != 0 {
		t.Errorf("protocol: empty text not read:%v", err)
	}
	err = json.Unmarshal([]byte(`null`), &empty)
	if err != nil || empty == nil {
		t.Errorf("protocol: null changed the value or failed:%v", err)
	}
	data, _ = json.Marshal(URLEncodedBase64(nil))
	if string(data) != "null" {
		t.Errorf("protocol: nil bytes not sent as null:%s", data)
	}

	// Standard base64, other characters and other json types are refused
	for _, text := range []string{`"+//+AQ"`, `"-__-A"`, `"not base64!"`, `12`, `{}`, `["-__-AQ"]`} {
		var read URLEncodedBase64
		err = json.Unmarshal([]byte(text), &read)
		if err == nil {
			t.Errorf("protocol: accepted:%s as:%v", text, read)
		}
	}
}

// TestCreateChallenge tests challenges are random and of the length required
func TestCreateChallenge(t *testing.T) {
	first, err := CreateChallenge()
	second, _ := CreateChallenge()
	if err != nil || len(first) != ChallengeLength || bytes.Equal(first, second) || bytes.Equal(first, make([]byte, ChallengeLength)) {
		t.Errorf("protocol: wrong challenge:%v err:%v", first, err)
	}
}

// TestClientDataVerify tests what the browser reports must be for our request, challenge and origins
func TestClientDataVerify(t *testing.T) {
	origins := []string{"https://example.com", "https://www.example.com"}
	valid := CollectedClientData{Type: AssertCeremony, Challenge: "abc123", Origin: "https://www.example.com"}

	err := valid.Verify("abc123", AssertCeremony, origins)
	if err != nil {
		t.Fatalf("protocol: valid client data refused:%s", err)
	}

	tests := map[string]func(c *CollectedClientData) (string, string, []string){
		"another request": func(c *CollectedClientData) (string, string, []string) {
			return "abc123", CreateCeremony, origins
		},
		"another challenge": func(c *CollectedClientData) (string, string, []string) {
			return "abc124", AssertCeremony, origins
		},
		"longer challenge": func(c *CollectedClientData) (string, string, []string) {
			return "abc1234", AssertCeremony, origins
		},
		"no challenge expected": func(c *CollectedClientData) (string, string, []string) {
			c.Challenge = ""
			return "", AssertCeremony, origins
		},
		"no origins": func(c *CollectedClientData) (string, string, []string) {
			return "abc123", AssertCeremony, nil
		},
		"empty origin": func(c *CollectedClientData) (string, string, []string) {
			c.Origin = ""
			return "abc123", AssertCeremony, []string{""}
		},
		"origin with our origin as a prefix": func(c *CollectedClientData) (string, string, []string) {
			c.Origin = "https://www.example.com.evil.net"
			return "abc123", AssertCeremony, origins
		},
		"embedded": func(c *CollectedClientData) (string, string, []string) {
			c.CrossOrigin = true
			return "abc123", AssertCeremony, origins
		},
		"top origin": func(c *CollectedClientData) (string, string, []string) {
			c.TopOrigin = "https://www.example.com"
			return "abc123", AssertCeremony, origins
		},
	}
	for name, change := range tests {
		clientData := valid
		challenge, ceremony, allowed := change(&clientData)
		err = clientData.Verify(challenge, ceremony, allowed)
		if err == nil {
			t.Errorf("protocol: client data accepted for:%s", name)
		}
	}
}

// TestAuthenticatorData tests the data devices sign is read, and data cut short or added to is refused
func TestAuthenticatorData(t *testing.T) {
	key := []byte{0xA1, 0x01, 0x02}
	extension := []byte{0xA1, 0x61, 'a', 0xF5}

	var plain AuthenticatorData
	err := plain.Unmarshal(testAuthData("example.com", FlagUserPresent|FlagBackupEligible))
	if err != nil || plain.Counter != 5 || !plain.Flags.Has(FlagUserPresent) || plain.Flags.Has(FlagUserVerified) || !plain.Flags.Has(FlagBackupEligible) || plain.Flags.Has(FlagBackupState) {
		t.Errorf("protocol: wrong data read:%+v err:%v", plain, err)
	}
	if len(plain.AttData.CredentialID) != 0 {
		t.Errorf("protocol: passkey read from data without one")
	}

	var attested AuthenticatorData
	err = attested.Unmarshal(testAttestedData([]byte("credential"), key))
	if err != nil || string(attested.AttData.CredentialID) != "credential" || !bytes.Equal(attested.AttData.CredentialPublicKey, key) || string(attested.AttData.AAGUID) != "0123456789abcdef" {
		t.Errorf("protocol: wrong passkey read:%+v err:%v", attested.AttData, err)
	}

	// Extensions may follow the passkey, or the fixed part
	withExtension := testAttestedData([]byte("credential"), key)
	withExtension[32] |= byte(FlagHasExtensions)
	withExtension = append(withExtension, extension...)
	var extended AuthenticatorData
	err = extended.Unmarshal(withExtension)
	if err != nil || !bytes.Equal(extended.AttData.CredentialPublicKey, key) {
		t.Errorf("protocol: passkey with extensions not read err:%v", err)
	}
	err = extended.Unmarshal(append(testAuthData("example.com", FlagUserPresent|FlagHasExtensions), extension...))
	if err != nil {
		t.Errorf("protocol: extensions refused after the fixed part:%s", err)
	}

	longID := bytes.Repeat([]byte{1}, MaxCredentialIDLength+1)
	attestedData := testAttestedData([]byte("credential"), key)
	tests := map[string][]byte{
		"empty":                       {},
		"short":                       testAuthData("example.com", FlagUserPresent)[:36],
		"data after the fixed part":   append(testAuthData("example.com", FlagUserPresent), 0x00),
		"passkey flag without one":    testAuthData("example.com", FlagUserPresent|FlagAttestedCredentialData),
		"passkey cut in the model":    attestedData[:37+10],
		"passkey cut in the id":       attestedData[:37+18+4],
		"passkey without a key":       testAttestedData([]byte("credential"), nil),
		"passkey without an id":       testAttestedData(nil, key),
		"passkey id too long":         testAttestedData(longID, key),
		"passkey key cut short":       testAttestedData([]byte("credential"), key[:2]),
		"data after the key":          testAttestedData([]byte("credential"), append(append([]byte{}, key...), 0x00)),
		"extension flag without one":  testAuthData("example.com", FlagUserPresent|FlagHasExtensions),
		"extensions not a map":        append(testAuthData("example.com", FlagUserPresent|FlagHasExtensions), 0x01),
		"data after the extensions":   append(append(testAuthData("example.com", FlagUserPresent|FlagHasExtensions), extension...), 0x00),
		"extensions without the flag": append(testAuthData("example.com", FlagUserPresent), extension...),
	}
	for name, data := range tests {
		var read AuthenticatorData
		err = read.Unmarshal(data)
		if err == nil {
			t.Errorf("protocol: data accepted for:%s", name)
		}
	}
}

// TestAuthenticatorDataVerify tests the device must sign for our domain, with the user present and verified
func TestAuthenticatorDataVerify(t *testing.T) {
	read := func(domain string, flags AuthenticatorFlags) *AuthenticatorData {
		data := &AuthenticatorData{}
		err := data.Unmarshal(testAuthData(domain, flags))
		if err != nil {
			t.Fatalf("protocol: data not read:%s", err)
		}
		return data
	}

	verified := FlagUserPresent | FlagUserVerified
	err := read("example.com", verified).Verify("example.com")
	if err != nil {
		t.Errorf("protocol: valid data refused:%s", err)
	}
	err = read("example.com", verified|FlagBackupEligible|FlagBackupState).Verify("example.com")
	if err != nil {
		t.Errorf("protocol: synced passkey refused:%s", err)
	}

	tests := map[string]error{
		"another domain":      read("example.net", verified).Verify("example.com"),
		"a subdomain":         read("www.example.com", verified).Verify("example.com"),
		"no domain":           read("", verified).Verify(""),
		"user not present":    read("example.com", FlagUserVerified).Verify("example.com"),
		"user not verified":   read("example.com", FlagUserPresent).Verify("example.com"),
		"synced not syncable": read("example.com", verified|FlagBackupState).Verify("example.com"),
		"no flags":            read("example.com", 0).Verify("example.com"),
		"short hash":          (&AuthenticatorData{RPIDHash: []byte{1, 2, 3}, Flags: verified}).Verify("example.com"),
		"no hash":             (&AuthenticatorData{Flags: verified}).Verify("example.com"),
	}
	for name, err := range tests {
		if err == nil {
			t.Errorf("protocol: data accepted for:%s", name)
		}
	}
}

// testCreation returns the json a browser sends for a new passkey, with these changes
func testCreation(change func(credential, response map[string]any)) []byte {
	id := []byte("credential")
	authData := testAttestedData(id, []byte{0xA1, 0x01, 0x02})

	// The attestation: fmt none, an empty statement and the data from the device
	attestation := []byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(authData))}
	attestation = append(attestation, authData...)

	response := map[string]any{
		"clientDataJSON":    encode([]byte(`{"type":"webauthn.create","challenge":"abc123","origin":"https://www.example.com","crossOrigin":false,"other":"ignored"}`)),
		"attestationObject": encode(attestation),
		"transports":        []string{"internal"},
	}
	credential := map[string]any{"id": encode(id), "rawId": encode(id), "type": "public-key", "response": response}
	if change != nil {
		change(credential, response)
	}
	data, _ := json.Marshal(credential)
	return data
}

// testAssertion returns the json a browser sends for a login, with these changes
func testAssertion(change func(credential, response map[string]any)) []byte {
	id := []byte("credential")
	response := map[string]any{
		"clientDataJSON":    encode([]byte(`{"type":"webauthn.get","challenge":"abc123","origin":"https://www.example.com"}`)),
		"authenticatorData": encode(testAuthData("example.com", FlagUserPresent|FlagUserVerified)),
		"signature":         encode([]byte("signature")),
		"userHandle":        encode([]byte("user-7")),
	}
	credential := map[string]any{"id": encode(id), "rawId": encode(id), "type": "public-key", "authenticatorAttachment": "platform", "response": response}
	if change != nil {
		change(credential, response)
	}
	data, _ := json.Marshal(credential)
	return data
}

// TestParseCreation tests the answer of a browser for a new passkey is read, and malformed answers refused
func TestParseCreation(t *testing.T) {
	parsed, err := ParseCredentialCreationResponseBytes(testCreation(nil))
	if err != nil {
		t.Fatalf("protocol: valid answer refused:%v", err)
	}
	if string(parsed.RawID) != "credential" {
		t.Errorf("protocol: wrong credential read:%s", parsed.RawID)
	}
	clientData := parsed.ClientData
	if clientData.Type != CreateCeremony || clientData.Challenge != "abc123" || clientData.Origin != "https://www.example.com" || clientData.CrossOrigin {
		t.Errorf("protocol: wrong client data read:%+v", clientData)
	}
	if string(parsed.AuthData.AttData.CredentialID) != "credential" {
		t.Errorf("protocol: wrong attestation read:%+v", parsed.AuthData)
	}
	if len(parsed.Transports) != 1 || parsed.Transports[0] != "internal" {
		t.Errorf("protocol: wrong transports read:%v", parsed.Transports)
	}

	tests := map[string][]byte{
		"empty":           {},
		"not json":        []byte("not json"),
		"a json array":    []byte("[]"),
		"json then more":  append(testCreation(nil), []byte(` {"id":"x"}`)...),
		"an empty object": []byte("{}"),
		"no id":           testCreation(func(c, r map[string]any) { delete(c, "id") }),
		"no raw id":       testCreation(func(c, r map[string]any) { delete(c, "rawId") }),
		"id not the raw id": testCreation(func(c, r map[string]any) {
			c["id"] = encode([]byte("another"))
		}),
		"padded id": testCreation(func(c, r map[string]any) {
			c["id"] = base64.URLEncoding.EncodeToString([]byte("credential"))
		}),
		"id too long": testCreation(func(c, r map[string]any) {
			long := bytes.Repeat([]byte{1}, MaxCredentialIDLength+1)
			c["id"] = encode(long)
			c["rawId"] = encode(long)
		}),
		"another type":         testCreation(func(c, r map[string]any) { c["type"] = "password" }),
		"no type":              testCreation(func(c, r map[string]any) { delete(c, "type") }),
		"no response":          testCreation(func(c, r map[string]any) { delete(c, "response") }),
		"no client data":       testCreation(func(c, r map[string]any) { delete(r, "clientDataJSON") }),
		"client data not json": testCreation(func(c, r map[string]any) { r["clientDataJSON"] = encode([]byte("not json")) }),
		"client data not text": testCreation(func(c, r map[string]any) { r["clientDataJSON"] = 12 }),
		"no attestation":       testCreation(func(c, r map[string]any) { delete(r, "attestationObject") }),
		"attestation not cbor": testCreation(func(c, r map[string]any) { r["attestationObject"] = encode([]byte{0xFF}) }),
		"attestation not a map": testCreation(func(c, r map[string]any) {
			r["attestationObject"] = encode([]byte{0x01})
		}),
		"attestation without data": testCreation(func(c, r map[string]any) {
			r["attestationObject"] = encode([]byte{0xA2, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0})
		}),
		"attestation with short data": testCreation(func(c, r map[string]any) {
			r["attestationObject"] = encode([]byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x41, 0x00})
		}),
		"attestation then more": testCreation(func(c, r map[string]any) {
			var attestation URLEncodedBase64
			_ = json.Unmarshal([]byte(`"`+r["attestationObject"].(string)+`"`), &attestation)
			r["attestationObject"] = encode(append(attestation, 0x00))
		}),
	}
	for name, data := range tests {
		parsed, err = ParseCredentialCreationResponseBytes(data)
		if err == nil || parsed != nil {
			t.Errorf("protocol: answer accepted for:%s", name)
		}
	}
}

// TestParseAssertion tests the answer of a browser for a login is read, and malformed answers refused
func TestParseAssertion(t *testing.T) {
	parsed, err := ParseCredentialRequestResponseBytes(testAssertion(nil))
	if err != nil {
		t.Fatalf("protocol: valid answer refused:%v", err)
	}
	if string(parsed.RawID) != "credential" {
		t.Errorf("protocol: wrong credential read:%s", parsed.RawID)
	}
	if string(parsed.Signature) != "signature" || string(parsed.UserHandle) != "user-7" {
		t.Errorf("protocol: wrong signature or user handle read:%+v", parsed)
	}
	if parsed.ClientData.Type != AssertCeremony || parsed.AuthData.Counter != 5 {
		t.Errorf("protocol: wrong client or authenticator data read:%+v", parsed)
	}
	if !strings.Contains(string(parsed.RawClientDataJSON), "webauthn.get") || len(parsed.RawAuthenticatorData) != 37 {
		t.Errorf("protocol: signed data not kept as sent")
	}

	// A login without a user handle is read, and refused later when it is checked
	parsed, err = ParseCredentialRequestResponseBytes(testAssertion(func(c, r map[string]any) { r["userHandle"] = "" }))
	if err != nil || len(parsed.UserHandle) != 0 {
		t.Errorf("protocol: answer without user handle not read:%v", err)
	}

	tests := map[string][]byte{
		"empty":                    {},
		"not json":                 []byte("not json"),
		"no id":                    testAssertion(func(c, r map[string]any) { delete(c, "id") }),
		"id not the raw id":        testAssertion(func(c, r map[string]any) { c["rawId"] = encode([]byte("another")) }),
		"another type":             testAssertion(func(c, r map[string]any) { c["type"] = "password" }),
		"no client data":           testAssertion(func(c, r map[string]any) { delete(r, "clientDataJSON") }),
		"client data not json":     testAssertion(func(c, r map[string]any) { r["clientDataJSON"] = encode([]byte("{")) }),
		"no authenticator data":    testAssertion(func(c, r map[string]any) { delete(r, "authenticatorData") }),
		"authenticator data short": testAssertion(func(c, r map[string]any) { r["authenticatorData"] = encode([]byte{1, 2, 3}) }),
		"no signature":             testAssertion(func(c, r map[string]any) { delete(r, "signature") }),
		"empty signature":          testAssertion(func(c, r map[string]any) { r["signature"] = "" }),
		"signature not base64url":  testAssertion(func(c, r map[string]any) { r["signature"] = "a+b/c" }),
		"a creation answer":        testCreation(nil),
	}
	for name, data := range tests {
		parsed, err = ParseCredentialRequestResponseBytes(data)
		if err == nil || parsed != nil {
			t.Errorf("protocol: answer accepted for:%s", name)
		}
	}
}

// TestError tests the cause of an error is kept as details are added
func TestError(t *testing.T) {
	_, err := ParseCredentialRequestResponseBytes([]byte("not json"))
	var syntaxErr *json.SyntaxError
	if !errors.As(err, &syntaxErr) {
		t.Errorf("protocol: cause not kept:%s", err)
	}
}
