package passkey_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/kennygrant/passkey"
)

const (
	testDomain = "example.com"
	testOrigin = "https://www.example.com"
)

// testConfig returns the settings for the test site
func testConfig() *passkey.Config {
	return &passkey.Config{
		Domain:   testDomain,
		SiteName: "Example",
		Origins:  []string{"https://example.com", testOrigin},
		Timeout:  5 * time.Minute,
	}
}

// testSite returns a Site for the test settings
func testSite(t *testing.T) *passkey.Site {
	site, err := passkey.New(testConfig())
	if err != nil {
		t.Fatalf("passkey: config refused:%s", err)
	}
	return site
}

// testCreate makes a passkey for the user on the device. The session may be changed before the answer is checked.
func testCreate(t *testing.T, site *passkey.Site, user *testUser, device *testDevice, changeSession func(s *passkey.SessionData)) (*passkey.Credential, error) {
	creation, session, err := site.StartRegistration(user)
	if err != nil {
		t.Fatalf("passkey: start failed:%s", err)
	}
	if changeSession != nil {
		changeSession(session)
	}
	return site.CheckRegistration(user, *session, device.create(t, creation))
}

// testLogin logs in with the device, the session may be changed before the answer is checked
func testLogin(t *testing.T, site *passkey.Site, user *testUser, device *testDevice, changeSession func(s *passkey.SessionData)) (*passkey.Credential, error) {
	assertion, session, err := site.StartLogin()
	if err != nil {
		t.Fatalf("passkey: start login failed:%s", err)
	}
	if changeSession != nil {
		changeSession(session)
	}
	find := func(rawID, userHandle []byte) (passkey.User, error) {
		for _, c := range user.credentials {
			if bytes.Equal(c.ID, rawID) {
				return user, nil
			}
		}
		return nil, errors.New("no such passkey")
	}
	found, credential, err := site.CheckLogin(find, *session, device.login(t, assertion))
	if err != nil {
		if found != nil || credential != nil {
			t.Errorf("passkey: user or credential returned with error:%s", err)
		}
		return nil, err
	}
	if found != passkey.User(user) {
		t.Errorf("passkey: wrong user returned")
	}
	return credential, nil
}

// detail returns the full detail of an error
func detail(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

// TestCreateAndLogin tests a synced passkey can be made on a device and then used to log in
func TestCreateAndLogin(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte{0, 0, 0, 0, 0, 0, 0, 42}}
	device := newTestDevice(t, testDomain, testOrigin)

	credential, err := testCreate(t, site, user, device, nil)
	if err != nil {
		t.Fatalf("passkey: create failed:%s", detail(err))
	}
	if !bytes.Equal(credential.ID, device.credentialID) || !bytes.Equal(credential.PublicKey, device.publicKey()) {
		t.Errorf("passkey: wrong id or key stored")
	}
	if len(credential.Transports) != 2 || credential.Transports[0] != "internal" || credential.Transports[1] != "hybrid" {
		t.Errorf("passkey: wrong transports stored:%v", credential.Transports)
	}
	if credential.SignCount != 0 || !bytes.Equal(credential.ProviderID, make([]byte, 16)) {
		t.Errorf("passkey: wrong device details stored:%+v", credential)
	}
	if !bytes.Equal(device.userHandle, user.handle) {
		t.Errorf("passkey: wrong user handle given to device:%v", device.userHandle)
	}

	user.credentials = []passkey.Credential{*credential}
	used, err := testLogin(t, site, user, device, nil)
	if err != nil {
		t.Fatalf("passkey: login failed:%s", detail(err))
	}
	if !bytes.Equal(used.ID, device.credentialID) {
		t.Errorf("passkey: wrong credential returned:%+v", used)
	}
	if used.SignCount != 0 {
		t.Errorf("passkey: count changed for a passkey which does not count:%d", used.SignCount)
	}

	// A passkey which stops being synced still logs in
	device.flags = flagUserPresent | flagUserVerified | flagBackupEligible
	_, err = testLogin(t, site, user, device, nil)
	if err != nil {
		t.Errorf("passkey: login refused once no longer synced:%s", detail(err))
	}

	// The page on our other origin may use it too
	device.origin = "https://example.com"
	_, err = testLogin(t, site, user, device, nil)
	if err != nil {
		t.Errorf("passkey: login refused on second origin:%s", detail(err))
	}
}

// TestSetup tests the package functions use the Site made by Setup
func TestSetup(t *testing.T) {
	if err := passkey.Setup(&passkey.Config{}); err == nil {
		t.Errorf("passkey: empty config accepted")
	}
	if err := passkey.Setup(testConfig()); err != nil || passkey.Default == nil {
		t.Fatalf("passkey: setup failed:%s", detail(err))
	}

	user := &testUser{handle: []byte("user-9")}
	device := newTestDevice(t, testDomain, testOrigin)
	creation, session, err := passkey.StartRegistration(user)
	if err != nil {
		t.Fatalf("passkey: start failed:%s", err)
	}
	credential, err := passkey.CheckRegistration(user, *session, device.create(t, creation))
	if err != nil {
		t.Fatalf("passkey: create failed:%s", err)
	}
	user.credentials = []passkey.Credential{*credential}

	assertion, session, err := passkey.StartLogin()
	if err != nil {
		t.Fatalf("passkey: start login failed:%s", err)
	}
	find := func(rawID, userHandle []byte) (passkey.User, error) { return user, nil }
	found, _, err := passkey.CheckLogin(find, *session, device.login(t, assertion))
	if err != nil || found != passkey.User(user) {
		t.Errorf("passkey: login failed:%s", detail(err))
	}
}

// TestSecurityKey tests a passkey which counts its signatures and is not synced
func TestSecurityKey(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte("user-7")}
	device := newTestSecurityKey(t, testDomain, testOrigin)

	credential, err := testCreate(t, site, user, device, nil)
	if err != nil {
		t.Fatalf("passkey: create failed:%s", detail(err))
	}
	if credential.SignCount != 1 {
		t.Errorf("passkey: wrong count stored:%d", credential.SignCount)
	}
	if string(credential.ProviderID) != "0123456789abcdef" {
		t.Errorf("passkey: wrong provider stored:%q", credential.ProviderID)
	}
	user.credentials = []passkey.Credential{*credential}

	// The count goes up with each signature
	device.counter = 2
	used, err := testLogin(t, site, user, device, nil)
	if err != nil || used.SignCount != 2 {
		t.Fatalf("passkey: login failed or wrong count:%s", detail(err))
	}
	user.credentials = []passkey.Credential{*used}

	// A count which does not go up is refused, and the stored count kept
	for _, count := range []uint32{2, 1, 0} {
		device.counter = count
		_, err = testLogin(t, site, user, device, nil)
		if err == nil || user.credentials[0].SignCount != 2 {
			t.Errorf("passkey: login not refused for count:%d err:%v", count, err)
		}
	}

	device.counter = 3
	used, err = testLogin(t, site, user, device, nil)
	if err != nil || used.SignCount != 3 {
		t.Errorf("passkey: login refused for a count which went up err:%v", err)
	}
}

// TestOptions tests the options sent to browsers, which our page script passes to the device
func TestOptions(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte{0, 0, 0, 0, 0, 0, 0, 42}}

	// The passkeys the user already has are named, so that a device holding one does not make another
	user.credentials = []passkey.Credential{{ID: []byte{1, 2, 3}, Transports: []string{"internal"}}}

	creation, session, err := site.StartRegistration(user)
	if err != nil {
		t.Fatalf("passkey: start failed:%s", err)
	}
	data, _ := json.Marshal(creation)
	want := `{"publicKey":{"rp":{"name":"Example","id":"example.com"},` +
		`"user":{"name":"test@example.com","displayName":"Test User","id":"AAAAAAAAACo"},` +
		`"challenge":"` + creation.Response.Challenge.String() + `",` +
		`"pubKeyCredParams":[{"type":"public-key","alg":-7}],` +
		`"timeout":300000,` +
		`"excludeCredentials":[{"type":"public-key","id":"AQID","transports":["internal"]}],` +
		`"authenticatorSelection":{"requireResidentKey":true,"residentKey":"required","userVerification":"required"},` +
		`"attestation":"none"}}`
	if string(data) != want {
		t.Errorf("passkey: wrong creation options\n got:%s\nwant:%s", data, want)
	}
	if len(creation.Response.Challenge) != 32 || session.Challenge != creation.Response.Challenge.String() {
		t.Errorf("passkey: wrong challenge:%v session:%s", creation.Response.Challenge, session.Challenge)
	}
	if !bytes.Equal(session.UserID, user.handle) || session.RelyingPartyID != testDomain {
		t.Errorf("passkey: wrong session:%+v", session)
	}
	if session.Expires.Before(time.Now().Add(4*time.Minute)) || session.Expires.After(time.Now().Add(5*time.Minute+time.Second)) {
		t.Errorf("passkey: wrong session expiry:%s", session.Expires)
	}

	assertion, loginSession, err := site.StartLogin()
	if err != nil {
		t.Fatalf("passkey: start login failed:%s", err)
	}
	data, _ = json.Marshal(assertion)
	want = `{"publicKey":{"challenge":"` + assertion.Response.Challenge.String() + `","timeout":300000,"rpId":"example.com","userVerification":"required"}}`
	if string(data) != want {
		t.Errorf("passkey: wrong login options\n got:%s\nwant:%s", data, want)
	}
	if len(loginSession.UserID) != 0 || loginSession.RelyingPartyID != testDomain || loginSession.Expires.IsZero() || loginSession.Challenge == session.Challenge {
		t.Errorf("passkey: wrong login session:%+v", loginSession)
	}

	// Every challenge is new
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		_, s, _ := site.StartLogin()
		if seen[s.Challenge] || len(s.Challenge) != 43 {
			t.Fatalf("passkey: challenge repeated or short:%s", s.Challenge)
		}
		seen[s.Challenge] = true
	}

	// Users without a handle, or with one too long for devices, are refused
	for _, handle := range [][]byte{nil, {}, make([]byte, 65)} {
		_, _, err = site.StartRegistration(&testUser{handle: handle})
		if err == nil {
			t.Errorf("passkey: user handle of length:%d accepted", len(handle))
		}
	}
}

// TestSessionJSON tests a session kept as json between requests still verifies the answer
func TestSessionJSON(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte("user-7")}
	device := newTestDevice(t, testDomain, testOrigin)

	store := func(s *passkey.SessionData) {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("passkey: session not stored:%s", err)
		}
		*s = passkey.SessionData{}
		err = json.Unmarshal(data, s)
		if err != nil {
			t.Fatalf("passkey: session not read:%s", err)
		}
	}

	credential, err := testCreate(t, site, user, device, store)
	if err != nil {
		t.Fatalf("passkey: create failed with stored session:%s", detail(err))
	}
	user.credentials = []passkey.Credential{*credential}
	_, err = testLogin(t, site, user, device, store)
	if err != nil {
		t.Fatalf("passkey: login failed with stored session:%s", detail(err))
	}
}

// TestCreateRefused tests answers which are not for our challenge, from our pages, with the user verified, are refused
func TestCreateRefused(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte("user-7")}

	type change struct {
		device  func(d *testDevice)
		session func(s *passkey.SessionData)
	}
	tests := map[string]change{
		"another site":       {device: func(d *testDevice) { d.origin = "https://evil.example.net" }},
		"another subdomain":  {device: func(d *testDevice) { d.origin = "https://other.example.com" }},
		"http not https":     {device: func(d *testDevice) { d.origin = "http://www.example.com" }},
		"another port":       {device: func(d *testDevice) { d.origin = "https://www.example.com:8443" }},
		"origin with a path": {device: func(d *testDevice) { d.origin = "https://www.example.com/" }},
		"origin in capitals": {device: func(d *testDevice) { d.origin = "https://WWW.EXAMPLE.COM" }},
		"no origin":          {device: func(d *testDevice) { d.origin = "" }},
		"another domain":     {device: func(d *testDevice) { d.domain = "example.net" }},
		"user not verified":  {device: func(d *testDevice) { d.flags = flagUserPresent }},
		"user not present":   {device: func(d *testDevice) { d.flags = flagUserVerified }},
		"synced not syncable": {device: func(d *testDevice) {
			d.flags = flagUserPresent | flagUserVerified | flagBackupState
		}},
		"a login answer":    {device: func(d *testDevice) { d.kind = "webauthn.get" }},
		"no answer type":    {device: func(d *testDevice) { d.kind = " " }},
		"embedded page":     {device: func(d *testDevice) { d.embedded = true }},
		"another challenge": {session: func(s *passkey.SessionData) { s.Challenge = "c29tZSBvdGhlciBjaGFsbGVuZ2U" }},
		"no challenge":      {session: func(s *passkey.SessionData) { s.Challenge = "" }},
		"expired":           {session: func(s *passkey.SessionData) { s.Expires = time.Now().Add(-time.Second) }},
		"another user":      {session: func(s *passkey.SessionData) { s.UserID = []byte("user-8") }},
		"no user":           {session: func(s *passkey.SessionData) { s.UserID = nil }},
		"session of another domain": {session: func(s *passkey.SessionData) {
			s.RelyingPartyID = "example.net"
		}},
		"no session domain": {session: func(s *passkey.SessionData) { s.RelyingPartyID = "" }},
		"no expiry":         {session: func(s *passkey.SessionData) { s.Expires = time.Time{} }},
		"an rsa key":        {device: func(d *testDevice) { *d = *newTestRSADevice(t, d.domain, d.origin) }},
		"id differs from the device": {device: func(d *testDevice) {
			d.changeResponse = func(credential, response map[string]any) {
				credential["id"] = encode([]byte("another id"))
				credential["rawId"] = encode([]byte("another id"))
			}
		}},
		"no new passkey": {device: func(d *testDevice) {
			// Clear the flag for a new passkey, and cut the data to its fixed part
			d.changeAuthData = func(data []byte) []byte {
				data[32] &^= flagAttested
				return data[:37]
			}
		}},
		"public key cut short": {device: func(d *testDevice) {
			d.changeAuthData = func(data []byte) []byte { return data[:len(data)-1] }
		}},
		"data after the public key": {device: func(d *testDevice) {
			d.changeAuthData = func(data []byte) []byte { return append(data, 0x00) }
		}},
		"public key replaced by text": {device: func(d *testDevice) {
			d.changeAuthData = func(data []byte) []byte {
				cut := 37 + 16 + 2 + len(d.credentialID)
				return append(data[:cut:cut], cborText("no key")...)
			}
		}},
	}
	for name, c := range tests {
		device := newTestDevice(t, testDomain, testOrigin)
		if c.device != nil {
			c.device(device)
		}
		credential, err := testCreate(t, site, user, device, c.session)
		if err == nil || credential != nil {
			t.Errorf("passkey: create accepted for:%s", name)
		}
	}
}

// TestAttestationIgnored tests attestation in any format and extension data are accepted, and not checked
func TestAttestationIgnored(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte("user-7")}

	device := newTestDevice(t, testDomain, testOrigin)
	device.format = "packed"
	// A statement of an algorithm, a signature and a list of certificates
	device.statement = []byte{0xA3}
	device.statement = append(device.statement, cborText("alg")...)
	device.statement = append(device.statement, 0x26)
	device.statement = append(device.statement, cborText("sig")...)
	device.statement = append(device.statement, cborBytes([]byte("not a signature"))...)
	device.statement = append(device.statement, cborText("x5c")...)
	device.statement = append(device.statement, 0x81)
	device.statement = append(device.statement, cborBytes(make([]byte, 600))...)
	device.flags |= flagExtensions

	credential, err := testCreate(t, site, user, device, nil)
	if err != nil {
		t.Fatalf("passkey: create failed:%s", detail(err))
	}
	if !bytes.Equal(credential.PublicKey, device.publicKey()) {
		t.Errorf("passkey: wrong key stored with extension data")
	}

	user.credentials = []passkey.Credential{*credential}
	_, err = testLogin(t, site, user, device, nil)
	if err != nil {
		t.Errorf("passkey: login failed with extension data:%s", detail(err))
	}
}

// TestLoginRefused tests logins which are not for our challenge, from our pages, signed by the stored key, are refused
func TestLoginRefused(t *testing.T) {
	site := testSite(t)
	user := &testUser{handle: []byte("user-7")}
	device := newTestDevice(t, testDomain, testOrigin)
	credential, err := testCreate(t, site, user, device, nil)
	if err != nil {
		t.Fatalf("passkey: create failed:%s", detail(err))
	}
	user.credentials = []passkey.Credential{*credential}

	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	type change struct {
		device  func(d *testDevice)
		session func(s *passkey.SessionData)
	}
	tests := map[string]change{
		"another site":        {device: func(d *testDevice) { d.origin = "https://evil.example.net" }},
		"another domain":      {device: func(d *testDevice) { d.domain = "example.net" }},
		"user not verified":   {device: func(d *testDevice) { d.flags = flagUserPresent | flagBackupEligible | flagBackupState }},
		"user not present":    {device: func(d *testDevice) { d.flags = flagUserVerified | flagBackupEligible | flagBackupState }},
		"another key":         {device: func(d *testDevice) { d.ecKey = otherKey }},
		"another user handle": {device: func(d *testDevice) { d.userHandle = []byte("user-8") }},
		"no user handle":      {device: func(d *testDevice) { d.userHandle = nil }},
		"unknown passkey":     {device: func(d *testDevice) { d.credentialID = []byte("some other credential") }},
		"a create answer":     {device: func(d *testDevice) { d.kind = "webauthn.create" }},
		"embedded page":       {device: func(d *testDevice) { d.embedded = true }},
		"another challenge":   {session: func(s *passkey.SessionData) { s.Challenge = "c29tZSBvdGhlciBjaGFsbGVuZ2U" }},
		"no challenge":        {session: func(s *passkey.SessionData) { s.Challenge = "" }},
		"expired":             {session: func(s *passkey.SessionData) { s.Expires = time.Now().Add(-time.Second) }},
		"session for a user":  {session: func(s *passkey.SessionData) { s.UserID = []byte("user-7") }},
		"session of another domain": {session: func(s *passkey.SessionData) {
			s.RelyingPartyID = "example.net"
		}},
		"no session domain": {session: func(s *passkey.SessionData) { s.RelyingPartyID = "" }},
		"no expiry":         {session: func(s *passkey.SessionData) { s.Expires = time.Time{} }},
		"client data changed after signing": {device: func(d *testDevice) {
			d.changeResponse = func(credential, response map[string]any) {
				response["clientDataJSON"] = response["clientDataJSON"].(string) + "IA"
			}
		}},
		"count changed after signing": {device: func(d *testDevice) {
			d.changeResponse = func(credential, response map[string]any) {
				data, _ := base64.RawURLEncoding.DecodeString(response["authenticatorData"].(string))
				data[36]++
				response["authenticatorData"] = encode(data)
			}
		}},
		"signature changed": {device: func(d *testDevice) {
			d.changeResponse = func(credential, response map[string]any) {
				response["signature"] = encode([]byte("not a signature"))
			}
		}},
		"data after the signed data": {device: func(d *testDevice) {
			d.changeAuthData = func(data []byte) []byte { return append(data, 0x00) }
		}},
	}
	for name, c := range tests {
		changed := *device
		if c.device != nil {
			c.device(&changed)
		}
		used, err := testLogin(t, site, user, &changed, c.session)
		if err == nil || used != nil {
			t.Errorf("passkey: login accepted for:%s", name)
		}
	}

	// The passkey must belong to the user the handler finds
	stranger := &testUser{handle: user.handle}
	assertion, session, _ := site.StartLogin()
	parsed := device.login(t, assertion)
	_, _, err = site.CheckLogin(func(rawID, userHandle []byte) (passkey.User, error) { return stranger, nil }, *session, parsed)
	if err == nil {
		t.Errorf("passkey: login accepted for a user without the passkey")
	}

	// And the handler must find a user
	_, _, err = site.CheckLogin(func(rawID, userHandle []byte) (passkey.User, error) { return nil, nil }, *session, parsed)
	if err == nil {
		t.Errorf("passkey: login accepted with no user")
	}
	_, _, err = site.CheckLogin(nil, *session, parsed)
	if err == nil {
		t.Errorf("passkey: login accepted with no handler")
	}
	_, _, err = site.CheckLogin(func(rawID, userHandle []byte) (passkey.User, error) { return user, nil }, *session, nil)
	if err == nil {
		t.Errorf("passkey: login accepted with no answer")
	}

	// An answer cannot be used for the challenge of another login
	_, second, _ := site.StartLogin()
	_, _, err = site.CheckLogin(func(rawID, userHandle []byte) (passkey.User, error) { return user, nil }, *second, parsed)
	if err == nil {
		t.Errorf("passkey: login accepted for another challenge")
	}

	// Nor on a site with another domain, which gave the same challenge
	config := testConfig()
	config.Domain = "example.net"
	config.Origins = []string{testOrigin}
	other, _ := passkey.New(config)
	session.RelyingPartyID = "example.net"
	_, _, err = other.CheckLogin(func(rawID, userHandle []byte) (passkey.User, error) { return user, nil }, *session, parsed)
	if err == nil {
		t.Errorf("passkey: login accepted on another domain")
	}

	// The unchanged device still logs in
	_, err = testLogin(t, site, user, device, nil)
	if err != nil {
		t.Errorf("passkey: login failed after refusals:%s", detail(err))
	}
}

// TestConfig tests incomplete settings are refused, and times allowed are defaulted
func TestConfig(t *testing.T) {
	changes := map[string]func(c *passkey.Config){
		"no domain":    func(c *passkey.Config) { c.Domain = "" },
		"no name":      func(c *passkey.Config) { c.SiteName = "" },
		"no origins":   func(c *passkey.Config) { c.Origins = nil },
		"empty origin": func(c *passkey.Config) { c.Origins = []string{testOrigin, ""} },
	}
	for name, change := range changes {
		config := testConfig()
		change(config)
		_, err := passkey.New(config)
		if err == nil {
			t.Errorf("passkey: config accepted with:%s", name)
		}
	}
	_, err := passkey.New(nil)
	if err == nil {
		t.Errorf("passkey: nil config accepted")
	}

	// Without a time set, the default is given to browsers and enforced
	config := testConfig()
	config.Timeout = 0
	site, _ := passkey.New(config)
	creation, session, _ := site.StartRegistration(&testUser{handle: []byte("user-7")})
	assertion, loginSession, _ := site.StartLogin()
	if creation.Response.Timeout != 300000 || assertion.Response.Timeout != 300000 {
		t.Errorf("passkey: wrong default timeouts:%d %d", creation.Response.Timeout, assertion.Response.Timeout)
	}
	if session.Expires.Before(time.Now().Add(4*time.Minute)) || loginSession.Expires.Before(time.Now().Add(4*time.Minute)) {
		t.Errorf("passkey: sessions do not expire after the default time")
	}
}

/// DUMMY DEVICE USED IN TESTS ABOVE

// Flags a device sets in the data it signs
const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackupState    = 0x10
	flagAttested       = 0x40
	flagExtensions     = 0x80
)

// testUser is a user with passkeys
type testUser struct {
	handle      []byte
	credentials []passkey.Credential
}

func (u *testUser) PasskeyUserID() []byte                    { return u.handle }
func (u *testUser) PasskeyName() string                      { return "test@example.com" }
func (u *testUser) PasskeyDisplayName() string               { return "Test User" }
func (u *testUser) PasskeyCredentials() []passkey.Credential { return u.credentials }

// testDevice stands in for a phone, laptop or security key holding one passkey, and the browser it is used from
type testDevice struct {
	ecKey        *ecdsa.PrivateKey
	rsaKey       *rsa.PrivateKey // Signs in place of ecKey if set, which we do not accept
	credentialID []byte
	userHandle   []byte
	aaguid       []byte
	domain       string // The domain the device believes it is on
	origin       string // The origin of the page the browser reports
	flags        byte
	counter      uint32
	format       string // The attestation format the device reports
	statement    []byte // The attestation statement, as CBOR

	// kind replaces the type of request the browser reports, if set
	kind string
	// embedded is true if the browser reports the page is embedded in another site
	embedded bool
	// changeAuthData changes the data from the device before it is signed and sent
	changeAuthData func(data []byte) []byte
	// changeResponse changes the json the browser sends, after the device has signed
	changeResponse func(credential map[string]any, response map[string]any)
}

// newTestDevice returns a device on this domain and origin, which verifies the user and syncs its passkey
func newTestDevice(t *testing.T, domain, origin string) *testDevice {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("passkey: failed to make key:%s", err)
	}
	credentialID := make([]byte, 20)
	rand.Read(credentialID)
	return &testDevice{
		ecKey:        key,
		credentialID: credentialID,
		aaguid:       make([]byte, 16),
		domain:       domain,
		origin:       origin,
		flags:        flagUserPresent | flagUserVerified | flagBackupEligible | flagBackupState,
		format:       "none",
		statement:    []byte{0xA0},
	}
}

// newTestSecurityKey returns a device which counts its signatures and does not sync its passkey
func newTestSecurityKey(t *testing.T, domain, origin string) *testDevice {
	device := newTestDevice(t, domain, origin)
	device.flags = flagUserPresent | flagUserVerified
	device.counter = 1
	device.aaguid = []byte("0123456789abcdef")
	return device
}

// newTestRSADevice returns a device with an RSA key, which we do not accept
func newTestRSADevice(t *testing.T, domain, origin string) *testDevice {
	device := newTestDevice(t, domain, origin)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("passkey: failed to make key:%s", err)
	}
	device.rsaKey = key
	return device
}

// encode returns unpadded base64url text for bytes
func encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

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

// cborText returns a CBOR text string of under 24 bytes
func cborText(s string) []byte {
	return append([]byte{0x60 | byte(len(s))}, s...)
}

// publicKey returns the public key of the device as a COSE key
func (d *testDevice) publicKey() []byte {
	if d.rsaKey != nil {
		// An RSA key for RS256: modulus and exponent
		key := []byte{0xA4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20}
		key = append(key, cborBytes(d.rsaKey.N.Bytes())...)
		key = append(key, 0x21)
		key = append(key, cborBytes(big.NewInt(int64(d.rsaKey.E)).Bytes())...)
		return key
	}

	// An EC2 key for ES256 on P-256: x and y
	key := []byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	key = append(key, cborBytes(d.ecKey.X.FillBytes(make([]byte, 32)))...)
	key = append(key, 0x22)
	key = append(key, cborBytes(d.ecKey.Y.FillBytes(make([]byte, 32)))...)
	return key
}

// sign returns the signature of the device over data
func (d *testDevice) sign(t *testing.T, data []byte) []byte {
	hash := sha256.Sum256(data)
	var signature []byte
	var err error
	if d.rsaKey != nil {
		signature, err = rsa.SignPKCS1v15(rand.Reader, d.rsaKey, crypto.SHA256, hash[:])
	} else {
		signature, err = ecdsa.SignASN1(rand.Reader, d.ecKey, hash[:])
	}
	if err != nil {
		t.Fatalf("passkey: failed to sign:%s", err)
	}
	return signature
}

// clientData returns the json the browser adds to say which page asked and for which challenge
func (d *testDevice) clientData(kind, challenge string) []byte {
	if d.kind != "" {
		kind = d.kind
	}
	data, _ := json.Marshal(map[string]any{
		"type":        kind,
		"challenge":   challenge,
		"origin":      d.origin,
		"crossOrigin": d.embedded,
	})
	return data
}

// authData returns the data the device signs, with the new public key if attested
func (d *testDevice) authData(flags byte) []byte {
	domainHash := sha256.Sum256([]byte(d.domain))
	data := append([]byte{}, domainHash[:]...)
	data = append(data, flags)
	data = binary.BigEndian.AppendUint32(data, d.counter)

	if flags&flagAttested != 0 {
		data = append(data, d.aaguid...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(d.credentialID)))
		data = append(data, d.credentialID...)
		data = append(data, d.publicKey()...)
	}
	if flags&flagExtensions != 0 {
		// An extension map of one entry: credProps true
		data = append(data, 0xA1)
		data = append(data, cborText("credProps")...)
		data = append(data, 0xF5)
	}
	if d.changeAuthData != nil {
		data = d.changeAuthData(data)
	}
	return data
}

// create returns the json a browser sends after the device makes a passkey for these options
func (d *testDevice) create(t *testing.T, creation *passkey.RegistrationOptions) []byte {
	d.userHandle = creation.Response.User.ID

	// The attestation as a CBOR map: the format, a statement and the data from the device
	attestation := []byte{0xA3}
	attestation = append(attestation, cborText("fmt")...)
	attestation = append(attestation, cborText(d.format)...)
	attestation = append(attestation, cborText("attStmt")...)
	attestation = append(attestation, d.statement...)
	attestation = append(attestation, cborText("authData")...)
	attestation = append(attestation, cborBytes(d.authData(d.flags|flagAttested))...)

	response := map[string]any{
		"clientDataJSON":    encode(d.clientData("webauthn.create", creation.Response.Challenge.String())),
		"attestationObject": encode(attestation),
		"transports":        []string{"internal", "hybrid"},
	}
	return d.send(response)
}

// login returns the json a browser sends after the device signs this challenge with its passkey
func (d *testDevice) login(t *testing.T, assertion *passkey.LoginOptions) []byte {
	clientData := d.clientData("webauthn.get", assertion.Response.Challenge.String())
	authData := d.authData(d.flags)

	clientHash := sha256.Sum256(clientData)
	signature := d.sign(t, append(append([]byte{}, authData...), clientHash[:]...))

	response := map[string]any{
		"clientDataJSON":    encode(clientData),
		"authenticatorData": encode(authData),
		"signature":         encode(signature),
		"userHandle":        encode(d.userHandle),
	}
	return d.send(response)
}

// send returns the json for a response from the device, as our page script sends it
func (d *testDevice) send(response map[string]any) []byte {
	credential := map[string]any{
		"id":                      encode(d.credentialID),
		"rawId":                   encode(d.credentialID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
		"response":                response,
	}
	if d.changeResponse != nil {
		d.changeResponse(credential, response)
	}
	data, _ := json.Marshal(credential)
	return data
}
