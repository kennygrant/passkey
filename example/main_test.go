package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/kennygrant/passkey"
)

// testOrigin is the origin of the page the test browser reports
const testOrigin = "http://localhost:8080"

func TestMain(m *testing.M) {
	err := passkey.Setup(&passkey.Config{
		Domain:   rpID,
		SiteName: "Passkey Example",
		Origins:  []string{testOrigin},
	})
	if err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// TestSignUpAndLogin tests a new user can sign up with a passkey, log out, and log back in with it
func TestSignUpAndLogin(t *testing.T) {
	browser := newTestBrowser(NewServer())
	device := newTestDevice(t)

	if code, reply := browser.register(t, device, "alex"); code != http.StatusOK || reply["name"] != "alex" {
		t.Fatalf("example: sign up failed:%d %v", code, reply)
	}

	// The page gets what it needs to signal the device
	_, me := browser.send(t, "GET", "/me", nil)
	if me["name"] != "alex" || me["displayName"] != "alex" || me["rpId"] != rpID {
		t.Errorf("example: wrong user details:%v", me)
	}
	if me["userId"] != encode(device.userHandle) {
		t.Errorf("example: wrong user handle:%v", me["userId"])
	}
	ids, _ := me["passkeyIds"].([]any)
	if len(ids) != 1 || ids[0] != encode(device.credentialID) {
		t.Errorf("example: wrong passkey ids:%v", me["passkeyIds"])
	}

	browser.send(t, "POST", "/logout", nil)
	if _, me := browser.send(t, "GET", "/me", nil); len(me) != 0 {
		t.Errorf("example: still logged in after logout:%v", me)
	}

	if code, reply := browser.login(t, device); code != http.StatusOK || reply["name"] != "alex" {
		t.Fatalf("example: login failed:%d %v", code, reply)
	}
	if _, me := browser.send(t, "GET", "/me", nil); me["name"] != "alex" {
		t.Errorf("example: not logged in after login:%v", me)
	}
}

// TestAddPasskey tests a user logged in can add a second passkey, but not the same one twice
func TestAddPasskey(t *testing.T) {
	browser := newTestBrowser(NewServer())
	phone := newTestDevice(t)
	laptop := newTestDevice(t)
	browser.register(t, phone, "alex")

	if code, reply := browser.register(t, laptop, ""); code != http.StatusOK {
		t.Fatalf("example: adding a passkey failed:%d %v", code, reply)
	}
	_, me := browser.send(t, "GET", "/me", nil)
	if ids, _ := me["passkeyIds"].([]any); len(ids) != 2 {
		t.Errorf("example: wrong passkey ids:%v", me["passkeyIds"])
	}

	if code, _ := browser.register(t, phone, ""); code != http.StatusBadRequest {
		t.Errorf("example: same passkey added twice:%d", code)
	}

	// Either passkey logs in
	for _, device := range []*testDevice{phone, laptop} {
		browser.send(t, "POST", "/logout", nil)
		if code, reply := browser.login(t, device); code != http.StatusOK {
			t.Errorf("example: login failed:%d %v", code, reply)
		}
	}
}

// TestSignUpRefused tests a sign up needs a name which is not taken
func TestSignUpRefused(t *testing.T) {
	server := NewServer()
	newTestBrowser(server).register(t, newTestDevice(t), "alex")

	browser := newTestBrowser(server)
	for _, name := range []string{"", "  ", "alex"} {
		if code, _ := browser.send(t, "POST", "/register/start", map[string]string{"name": name}); code != http.StatusBadRequest {
			t.Errorf("example: sign up accepted for name:%q", name)
		}
	}
}

// TestReplay tests an answer from the device is accepted only once
func TestReplay(t *testing.T) {
	browser := newTestBrowser(NewServer())
	device := newTestDevice(t)
	browser.register(t, device, "alex")
	browser.send(t, "POST", "/logout", nil)

	_, options := browser.send(t, "POST", "/login/start", nil)
	answer := device.login(t, options)
	if code, _ := browser.send(t, "POST", "/login/check", answer); code != http.StatusOK {
		t.Fatalf("example: login failed:%d", code)
	}
	browser.send(t, "POST", "/logout", nil)
	if code, _ := browser.send(t, "POST", "/login/check", answer); code != http.StatusBadRequest {
		t.Errorf("example: replayed login accepted:%d", code)
	}
}

// TestUnknownPasskey tests a login with a passkey the server no longer knows, as after a restart, says so
// for the page to signal the device
func TestUnknownPasskey(t *testing.T) {
	device := newTestDevice(t)
	newTestBrowser(NewServer()).register(t, device, "alex")

	browser := newTestBrowser(NewServer())
	code, reply := browser.login(t, device)
	if code != http.StatusUnauthorized || reply["unknownPasskey"] != true {
		t.Errorf("example: unknown passkey not reported:%d %v", code, reply)
	}

	// Any other failure must not ask the device to forget the passkey
	server := NewServer()
	newTestBrowser(server).register(t, device, "alex")
	device.ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	code, reply = newTestBrowser(server).login(t, device)
	if code != http.StatusUnauthorized || reply["unknownPasskey"] != nil {
		t.Errorf("example: wrong reply for a bad signature:%d %v", code, reply)
	}
}

// TestPage tests the page and script are served
func TestPage(t *testing.T) {
	browser := newTestBrowser(NewServer())
	for _, path := range []string{"/", "/passkey.js"} {
		recorder := httptest.NewRecorder()
		browser.handler.ServeHTTP(recorder, httptest.NewRequest("GET", path, nil))
		if recorder.Code != http.StatusOK || recorder.Body.Len() == 0 {
			t.Errorf("example: %s not served:%d", path, recorder.Code)
		}
	}
}

// testBrowser sends requests to the server, keeping its session cookie as a browser would
type testBrowser struct {
	handler http.Handler
	cookies []*http.Cookie
}

func newTestBrowser(s *Server) *testBrowser {
	return &testBrowser{handler: s.Routes()}
}

// send sends the body as json, or as it is if already bytes, and returns the status and json reply
func (b *testBrowser) send(t *testing.T, method, path string, body any) (int, map[string]any) {
	data, ok := body.([]byte)
	if !ok && body != nil {
		data, _ = json.Marshal(body)
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(data))
	for _, c := range b.cookies {
		request.AddCookie(c)
	}
	recorder := httptest.NewRecorder()
	b.handler.ServeHTTP(recorder, request)
	if cookies := recorder.Result().Cookies(); len(cookies) > 0 {
		b.cookies = cookies
	}

	var reply map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &reply); err != nil {
		t.Fatalf("example: %s %s sent no json:%s", method, path, recorder.Body.String())
	}
	return recorder.Code, reply
}

// register makes a passkey on the device, for a new user with this name or for the user logged in
func (b *testBrowser) register(t *testing.T, device *testDevice, name string) (int, map[string]any) {
	var form any
	if name != "" {
		form = map[string]string{"name": name}
	}
	code, options := b.send(t, "POST", "/register/start", form)
	if code != http.StatusOK {
		t.Fatalf("example: register start failed:%d %v", code, options)
	}
	return b.send(t, "POST", "/register/check", device.create(t, options))
}

// login logs in with the passkey on the device
func (b *testBrowser) login(t *testing.T, device *testDevice) (int, map[string]any) {
	code, options := b.send(t, "POST", "/login/start", nil)
	if code != http.StatusOK {
		t.Fatalf("example: login start failed:%d %v", code, options)
	}
	return b.send(t, "POST", "/login/check", device.login(t, options))
}

// testDevice stands in for a device holding one synced passkey, and the browser it is used from
type testDevice struct {
	ecKey        *ecdsa.PrivateKey
	credentialID []byte
	userHandle   []byte
}

func newTestDevice(t *testing.T) *testDevice {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("example: failed to make key:%s", err)
	}
	return &testDevice{ecKey: key, credentialID: randomBytes(16)}
}

// create returns the json the page sends after the device makes a passkey for these options
func (d *testDevice) create(t *testing.T, options map[string]any) []byte {
	publicKey := options["publicKey"].(map[string]any)
	user := publicKey["user"].(map[string]any)
	d.userHandle = decode(t, user["id"].(string))

	// An EC2 key for ES256 on P-256, as a COSE map: x and y
	key := []byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	key = append(key, d.ecKey.X.FillBytes(make([]byte, 32))...)
	key = append(key, 0x22, 0x58, 0x20)
	key = append(key, d.ecKey.Y.FillBytes(make([]byte, 32))...)

	// The data from the device: the new passkey's model, id and key
	authData := d.authData(0x40)
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(d.credentialID)))
	authData = append(authData, d.credentialID...)
	authData = append(authData, key...)

	// The attestation as a CBOR map: format none, an empty statement, and the data from the device
	attestation := []byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e'}
	attestation = append(attestation, 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0)
	attestation = append(attestation, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(authData)))
	attestation = append(attestation, authData...)

	return d.send(map[string]any{
		"clientDataJSON":    encode(d.clientData("webauthn.create", publicKey["challenge"].(string))),
		"attestationObject": encode(attestation),
		"transports":        []string{"internal", "hybrid"},
	})
}

// login returns the json the page sends after the device signs the challenge in these options
func (d *testDevice) login(t *testing.T, options map[string]any) []byte {
	publicKey := options["publicKey"].(map[string]any)
	clientData := d.clientData("webauthn.get", publicKey["challenge"].(string))
	authData := d.authData(0)

	clientHash := sha256.Sum256(clientData)
	hash := sha256.Sum256(append(authData, clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, d.ecKey, hash[:])
	if err != nil {
		t.Fatalf("example: failed to sign:%s", err)
	}

	return d.send(map[string]any{
		"clientDataJSON":    encode(clientData),
		"authenticatorData": encode(authData[:37]),
		"signature":         encode(signature),
		"userHandle":        encode(d.userHandle),
	})
}

// authData returns the start of the data the device signs: the domain hash, flags and a counter of 0. The user
// is present and verified, and the passkey is synced.
func (d *testDevice) authData(flags byte) []byte {
	domainHash := sha256.Sum256([]byte(rpID))
	return append(domainHash[:], 0x01|0x04|0x08|0x10|flags, 0, 0, 0, 0)
}

// clientData returns the json the browser adds to say which page asked and for which challenge
func (d *testDevice) clientData(kind, challenge string) []byte {
	data, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": testOrigin})
	return data
}

// send returns the json for an answer from the device, as passkey.js sends it
func (d *testDevice) send(response map[string]any) []byte {
	data, _ := json.Marshal(map[string]any{
		"id":       encode(d.credentialID),
		"rawId":    encode(d.credentialID),
		"type":     "public-key",
		"response": response,
	})
	return data
}

func encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func decode(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("example: bad base64url:%s", err)
	}
	return b
}
