// Example is a minimal site which signs up and logs in users with passkeys, keeping everything in memory.
//
// Run it with go run ./example and open http://localhost:8080
package main

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/kennygrant/passkey"
)

//go:embed index.html passkey.js
var files embed.FS

// rpID is the domain passkeys are bound to
const rpID = "localhost"

// instructions are printed when the server starts, with the address it listens on
const instructions = `Passkey example listening on %[1]s

To try it:
  1. Open %[1]s in Chrome or Firefox (Safari may not keep the session cookie on localhost)
  2. Click Register, pick a name, and create a passkey when your device asks
  3. Click Log out, then Login, and choose that passkey
  4. Once logged in, click Add another passkey to make a second one

Users and passkeys are held in memory, and are forgotten when the server stops.
A passkey made in an earlier run stays on your device but won't log in.
Delete it from your device or password manager to use the same name again.

Press Ctrl+C to stop.

`

// errUnknownPasskey is returned at login when no user holds the passkey, so the page can ask the device to forget it
var errUnknownPasskey = errors.New("no user with that handle")

// User is a user of the site, with the passkeys they have made
type User struct {
	Handle   []byte // Random bytes stored on devices, made once and never changed
	Name     string
	Passkeys []passkey.Credential
}

func (u *User) PasskeyUserID() []byte                    { return u.Handle }
func (u *User) PasskeyName() string                      { return u.Name }
func (u *User) PasskeyDisplayName() string               { return u.Name }
func (u *User) PasskeyCredentials() []passkey.Credential { return u.Passkeys }

// Session is what the server keeps for one browser, found by a random id in a cookie
type Session struct {
	Ceremony *passkey.SessionData // The passkey request in progress, used once
	NewUser  *User                // A user signing up, kept until their first passkey is made
	User     *User                // The user logged in
}

// Server holds all users and sessions in memory, behind one lock
type Server struct {
	mu       sync.Mutex
	users    map[string]*User // By name
	sessions map[string]*Session
}

func main() {
	port := flag.Int("port", 8080, "port to listen on")
	flag.Parse()

	// Browsers treat localhost as secure, so passkeys work here without https
	origin := fmt.Sprintf("http://localhost:%d", *port)
	err := passkey.Setup(&passkey.Config{
		Domain:   rpID,
		SiteName: "Passkey Example",
		Origins:  []string{origin},
	})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf(instructions, origin)
	log.Fatal(http.ListenAndServe(fmt.Sprintf("localhost:%d", *port), NewServer().Routes()))
}

// NewServer returns a server with no users
func NewServer() *Server {
	return &Server{
		users:    map[string]*User{},
		sessions: map[string]*Session{},
	}
}

// Routes returns the page, the script and the handlers
func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /me", s.Me)
	mux.HandleFunc("POST /register/start", s.StartRegistration)
	mux.HandleFunc("POST /register/check", s.CheckRegistration)
	mux.HandleFunc("POST /login/start", s.StartLogin)
	mux.HandleFunc("POST /login/check", s.CheckLogin)
	mux.HandleFunc("POST /logout", s.Logout)
	return mux
}

// Me returns the user logged in, if any, with the details the page passes to signalUser in passkey.js
func (s *Server) Me(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session := s.session(w, r)
	user := session.User
	if user == nil {
		writeJSON(w, map[string]any{})
		return
	}
	var passkeyIDs []string
	for _, p := range user.Passkeys {
		passkeyIDs = append(passkeyIDs, base64.RawURLEncoding.EncodeToString(p.ID))
	}
	writeJSON(w, map[string]any{
		"rpId":        rpID,
		"userId":      base64.RawURLEncoding.EncodeToString(user.PasskeyUserID()),
		"name":        user.PasskeyName(),
		"displayName": user.PasskeyDisplayName(),
		"passkeyIds":  passkeyIDs,
	})
}

// StartRegistration asks for a new passkey, for the user logged in or for a new user with the name given
func (s *Server) StartRegistration(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session := s.session(w, r)
	user := session.User
	if user == nil {
		var form struct{ Name string }
		err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&form)
		name := strings.TrimSpace(form.Name)
		if err != nil || name == "" {
			writeError(w, "Enter a name", http.StatusBadRequest)
			return
		}
		if s.users[name] != nil {
			writeError(w, "That name is taken, log in instead", http.StatusBadRequest)
			return
		}
		user = &User{Handle: randomBytes(32), Name: name}
		session.NewUser = user
	}

	options, ceremony, err := passkey.StartRegistration(user)
	if err != nil {
		writeError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	session.Ceremony = ceremony
	writeJSON(w, options)
}

// CheckRegistration checks the new passkey and stores it, which creates the user if they are signing up
func (s *Server) CheckRegistration(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session := s.session(w, r)
	ceremony := session.Ceremony
	session.Ceremony = nil // Used once only, so that an answer cannot be replayed
	user := session.User
	if user == nil {
		user = session.NewUser
	}
	if ceremony == nil || user == nil {
		writeError(w, "No passkey request in progress", http.StatusBadRequest)
		return
	}

	credential, err := passkey.CheckRegistration(user, *ceremony, readBody(r))
	if err != nil {
		writeError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.credentialExists(credential.ID) {
		writeError(w, "That passkey is already registered", http.StatusBadRequest)
		return
	}

	user.Passkeys = append(user.Passkeys, *credential)
	if session.User == nil {
		if s.users[user.Name] != nil {
			writeError(w, "That name is taken, log in instead", http.StatusBadRequest)
			return
		}
		s.users[user.Name] = user
		session.NewUser = nil
		session.User = user
	}
	writeJSON(w, map[string]any{"name": user.Name})
}

// StartLogin asks the device for any passkey it holds for this site
func (s *Server) StartLogin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session := s.session(w, r)
	options, ceremony, err := passkey.StartLogin()
	if err != nil {
		writeError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	session.Ceremony = ceremony
	writeJSON(w, options)
}

// CheckLogin checks the signature of the passkey chosen, and logs in the user who owns it
func (s *Server) CheckLogin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session := s.session(w, r)
	ceremony := session.Ceremony
	session.Ceremony = nil // Used once only, so that an answer cannot be replayed
	if ceremony == nil {
		writeError(w, "No login in progress", http.StatusBadRequest)
		return
	}

	// Find the user by the handle the device stored with the passkey
	findUser := func(rawID, userHandle []byte) (passkey.User, error) {
		for _, user := range s.users {
			if string(user.Handle) == string(userHandle) {
				return user, nil
			}
		}
		return nil, errUnknownPasskey
	}

	found, credential, err := passkey.CheckLogin(findUser, *ceremony, readBody(r))
	if errors.Is(err, errUnknownPasskey) {
		// Say so, and the page will ask the device to forget this passkey
		log.Printf("login failed: %v", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]any{"error": "This passkey is no longer known here", "unknownPasskey": true})
		return
	}
	if err != nil {
		log.Printf("login failed: %v", err)
		writeError(w, "Login failed", http.StatusUnauthorized)
		return
	}
	user := found.(*User)

	// Store the new sign count
	for i := range user.Passkeys {
		if string(user.Passkeys[i].ID) == string(credential.ID) {
			user.Passkeys[i] = *credential
		}
	}

	session.User = user
	writeJSON(w, map[string]any{"name": user.Name})
}

// Logout ends the session, logging out the user
func (s *Server) Logout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session := s.session(w, r)
	*session = Session{}
	writeJSON(w, map[string]any{})
}

// session returns the session for the browser, starting one if it has none
func (s *Server) session(w http.ResponseWriter, r *http.Request) *Session {
	cookie, err := r.Cookie("__Host-session-passkeys-demo")
	if err == nil {
		session := s.sessions[cookie.Value]
		if session != nil {
			return session
		}
	}

	id := fmt.Sprintf("%x", randomBytes(32))
	session := &Session{}
	s.sessions[id] = session
	// The cookie is set to Secure, so the demo may break in Safari on localhost,
	// as Safari does not accept Secure cookies over http
	http.SetCookie(w, &http.Cookie{
		Name:     "__Host-session-passkeys-demo",
		Value:    id,
		Path:     "/",
		MaxAge:   30 * 24 * 60 * 60, // 30 days
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return session
}

// credentialExists reports whether any user has a passkey with this id
func (s *Server) credentialExists(id []byte) bool {
	for _, user := range s.users {
		for _, c := range user.Passkeys {
			if string(c.ID) == string(id) {
				return true
			}
		}
	}
	return false
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func readBody(r *http.Request) []byte {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	return body
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, message string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}
