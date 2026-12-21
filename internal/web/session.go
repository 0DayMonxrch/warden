package web

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// The __Host- prefix makes browsers refuse these cookies unless they are Secure, have Path=/
// and no Domain, so a sibling subdomain cannot set or overwrite them.
const (
	sessionCookie = "__Host-warden-session"
	loginCookie   = "__Host-warden-login"
	sessionTTL    = 6 * time.Hour // W11
	loginTTL      = 10 * time.Minute
)

// sealer encrypts and authenticates cookie values with AES-256-GCM (WS7), so the server keeps no
// session state and a client can neither read nor change its cookie. The cookie name is the
// additional data: a value sealed for the login cookie does not open as a session.
//
// Each value has a random 96-bit nonce; GCM stays safe for about 2^32 values per key, far above
// what one key sees between rotations. Rotating the key signs everyone out (single-key decision).
// Rejected: an HMAC-signed cookie, which would expose the email to anything that reads cookies.
type sealer struct {
	aead cipher.AEAD
}

func newSealer(key []byte) (*sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("session key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead: aead}, nil
}

func (s *sealer) seal(purpose string, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce) // crypto/rand.Read never fails
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plain, []byte(purpose))), nil
}

func (s *sealer) open(purpose, value string, v any) error {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return err
	}
	n := s.aead.NonceSize()
	if len(data) < n {
		return errors.New("cookie too short")
	}
	plain, err := s.aead.Open(nil, data[:n], data[n:], []byte(purpose))
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}

// session is the signed-in user. Name and email are only shown back to the user; UserID is
// what everything else keys on.
type session struct {
	UserID  string `json:"u"`
	Name    string `json:"n"`
	Email   string `json:"e"`
	Expires int64  `json:"x"` // checked here, not only by the browser, so a kept cookie still expires
}

type sessionKey struct{}

// sessions puts the request's session, if valid, into its context. Any invalid cookie counts as
// signed out.
func (a *auth) sessions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var s session
		if c, err := r.Cookie(sessionCookie); err == nil &&
			a.sealer.open(sessionCookie, c.Value, &s) == nil && time.Now().Unix() < s.Expires {
			r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, &s))
		}
		next.ServeHTTP(w, r)
	})
}

// userFrom returns the signed-in user, or nil.
func userFrom(ctx context.Context) *session {
	s, _ := ctx.Value(sessionKey{}).(*session)
	return s
}

func setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}
