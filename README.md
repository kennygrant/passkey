# Register and verify WebAuthn passkeys in 800 lines of Go

Passkey creates and verifies passkeys, with no dependencies and a small surface area. It stores nothing itself. Your app keeps each user's passkeys in its database, in a table keyed by credential ID, as a user may have several. This is a very simple version of WebAuthn, designed only for Go webapps which want to offer login with Passkeys.

Only the essentials of the standard are supported:
- Logins are discoverable: the device offers the user's passkeys, with no username asked for first
- Synced passkeys and device-bound ones such as security keys both work
- The device verifies the user every time, by biometric or PIN
- Only the modern ES256 algorithm is accepted, which all current devices support
- Attestation is neither asked for nor checked, so you can't limit which devices are allowed
- Extensions such as PRF are not supported
- Pages embedded in another website are always refused
- Origins must exactly match those in the config, in lowercase without a path
- The user handle sent at login must be that of the user found for the passkey
- A passkey whose sign count does not go up is refused, as it may have been copied


# Installing

```bash
go get github.com/kennygrant/passkey
```

It needs Go 1.25 or later  and has no dependencies.


# Example

The [example](example) folder holds a minimal site which signs up and logs in users with passkeys. When it stops, it forgets every user and passkey as they are held only in memory. A passkey made in an earlier run stays on your device, but it won't log in, because the server no longer knows it. In browsers which support it, the page then asks the device to forget that passkey; otherwise, delete it from your device or password manager to retry.

![The example site, logged in with a passkey](example/demo.jpg)

A real app stores its users in its database, along with a `passkey.Credential` for each of their passkeys. That holds the passkey's ID and public key, never the private key, which stays on the device.

```bash
go run ./example
```

Then open http://localhost:8080. Browsers treat localhost as secure, so passkeys work there without https.

- [main.go](example/main.go) holds the server and its handlers
- [passkey.js](example/passkey.js) is a module to copy whole into your own app, which exports `register()`, `login()` and `signalUser()`
- [index.html](example/index.html) is the page which calls them
- The session cookie is set to `Secure`, so the demo may break in Safari on localhost, as Safari may not accept Secure cookies over http.


# Usage

Making a passkey and logging in with one each take two requests. First the server sends a challenge to the browser and keeps a session. Then the browser sends back the device's answer, and the server checks it against that session.

Everything an app needs is in the `passkey` package. The WebAuthn data formats are handled in an internal package, which apps can't import and don't need to access.

## Server-side code (go)

Call `passkey.Setup` once at startup with your site's settings. `Domain` is the domain passkeys are bound to. `Origins` lists the exact origins of the pages that will call the browser API.

```go
err := passkey.Setup(&passkey.Config{
	Domain:   "example.com",
	SiteName: "Example",
	Origins:  []string{"https://example.com"},
})
```

### Public interface

After setup, four package functions make a passkey and then log in with it. Each takes two requests.

Making a passkey:

```go
options, session, err := passkey.StartRegistration(user)
// ...store the session, send the options to the browser
credential, err := passkey.CheckRegistration(user, *session, body)
// ...store the credential with the user
```

Logging in:

```go
options, session, err := passkey.StartLogin()
// ...store the session, send the options to the browser
user, credential, err := passkey.CheckLogin(findUser, *session, body)
// ...save the credential's new sign count, log in the user
```

`passkey.SessionData` must be stored on the server between the two requests, for example in your session store, keyed by a cookie, and deleted once used. It must not go to the browser, where it could be changed.

### User type

Your user type must implement `passkey.User`. The user handle returned by `PasskeyUserID` is stored on the device with each passkey. It identifies the user, not the passkey, which has its own `credential.ID`. It should be random bytes (at most 64), made once per user and never changed. Don't use an email address or any other personal detail.

```go
type User struct {
	Handle   []byte
	Email    string
	Name     string
	Passkeys []passkey.Credential
}

func (u *User) PasskeyUserID() []byte                        { return u.Handle }
func (u *User) PasskeyName() string                      { return u.Email }
func (u *User) PasskeyDisplayName() string               { return u.Name }
func (u *User) PasskeyCredentials() []passkey.Credential { return u.Passkeys }
```

## Making a passkey

The user must already be signed in, or be signing up.

```go
func StartRegistration(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	options, session, err := passkey.StartRegistration(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	saveSession(w, session)
	json.NewEncoder(w).Encode(options)
}

func CheckRegistration(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	session, ok := takeSession(r) // Read and delete, so that it can be used only once
	if !ok {
		http.Error(w, "no session", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	credential, err := passkey.CheckRegistration(user, session, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if credentialExists(credential.ID) {
		http.Error(w, "passkey already registered", http.StatusBadRequest)
		return
	}
	saveCredential(user, credential)
}
```

`CheckRegistration` and `CheckLogin` take the JSON body the browser sent, as it arrived, and read it themselves.

Reject a new passkey whose credential ID is already stored, as above. The library can't see your stored passkeys, and without this check a device could register an ID which already belongs to another user's passkey.

## Logging in

Logins are discoverable: the server doesn't name a user or passkey. The device offers the user the passkeys it holds for the site, and returns the user handle stored with the one they chose.

```go
func StartLogin(w http.ResponseWriter, r *http.Request) {
	options, session, err := passkey.StartLogin()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	saveSession(w, session)
	json.NewEncoder(w).Encode(options)
}

func CheckLogin(w http.ResponseWriter, r *http.Request) {
	session, ok := takeSession(r) // Read and delete, so that it can be used only once
	if !ok {
		http.Error(w, "no session", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Find the user by the handle the device stored with the passkey
	findUser := func(rawID, userHandle []byte) (passkey.User, error) {
		user, err := findUserByHandle(userHandle)
		if err != nil || user == nil {
			return nil, errors.New("no such user")
		}
		return user, nil
	}

	found, credential, err := passkey.CheckLogin(findUser, session, body)
	if err != nil {
		log.Printf("login failed: %v", err) // The detail is for your logs, not the user
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}
	user := found.(*User)

	// Store the new sign count
	updateCredential(user, credential)
	logIn(w, user)
}
```

`CheckLogin` returns the passkey with its sign count updated. Save it back over the stored copy, matched by `credential.ID`.

## Client-side code (js)

Only the browser can talk to the device which holds the passkey, so your page needs a little JavaScript to pass the options from your server to the browser, and the device's answer back. The options are JSON in the standard WebAuthn shape, and the browser's own JSON helpers read and write them:

```js
// Making a passkey
const options = await (await fetch("/register/start", {method: "POST"})).json();
const created = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey),
});
await fetch("/register/check", {method: "POST", body: JSON.stringify(created.toJSON())});

// Logging in
const request = await (await fetch("/login/start", {method: "POST"})).json();
const assertion = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(request.publicKey),
});
await fetch("/login/check", {method: "POST", body: JSON.stringify(assertion.toJSON())});
```

Older browsers lack these JSON helpers. [example/passkey.js](example/passkey.js) falls back to converting the base64url values itself, and is a fuller version of this to copy.

### Keeping devices up to date

A device keeps the name it was given with each passkey, and any passkey it made, even after the user changes their email or deletes the passkey on your site. Newer browsers let the page tell the device about such changes. These signals are hints: there is no challenge or signature, nothing comes back to the server, and browsers without them simply skip them.

- `PublicKeyCredential.signalCurrentUserDetails` updates the name shown for the user's passkeys
- `PublicKeyCredential.signalAllAcceptedCredentials` lists the passkey IDs the server still accepts for the user, so the device can hide the others
- `PublicKeyCredential.signalUnknownCredential` tells the device the server doesn't know the passkey just used for a login

The example calls the first two through `signalUser()` after each login, with details from its `/me` handler: the domain, the user handle and passkey IDs as base64url, and the user's names. It calls the third when its login handler reports that no user holds the passkey. Send that only when the passkey is truly unknown, not on any failed login, or a device may hide a passkey which still works.

### Serving several domains at once

An app serving more than one domain can instead call `passkey.New` once per domain int the go code, and use the `*passkey.Site` it returns, which has the same methods as the package functions. Or take this package and adapt it to your needs.

## Acknowledgements

This code is a very cut-down version of go-webauthn with only the parts which are absolutely required for a simple web service kept, and all outside dependencies removed. This library is a lot smaller: about 1 KLOC vs 12 KLOC, with zero dependencies outside the standard library.

I'd like to thank:
- [go-webauthn](https://github.com/go-webauthn/webauthn) - the inspiration for this project
- [webauthn](https://github.com/duo-labs/webauthn) - the inspiration for that project

To learn more about webauthn, visit [webauthn.io](https://webauthn.io/) and the [spec](https://www.w3.org/TR/webauthn-3)
