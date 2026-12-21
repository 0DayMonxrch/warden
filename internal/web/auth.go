package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const googleIssuer = "https://accounts.google.com"

// GoogleConfig is the OAuth client registered in Google Cloud Console.
type GoogleConfig struct {
	ClientID, ClientSecret string
	IssuerURL              string // tests only; empty means Google
}

// auth runs Google sign-in (OpenID Connect, authorization code flow with PKCE) and issues
// session cookies. The flow and its checks (WS6):
//
//  1. login: a random state, nonce and PKCE verifier go into a sealed, 10-minute cookie, and the
//     browser goes to Google. Nothing is stored on the server.
//  2. callback: state must match the cookie (stops login CSRF: an attacker's code cannot finish
//     in a victim's browser). The code is exchanged with the verifier (a stolen code is useless
//     without it). go-oidc checks the ID token's signature against Google's keys, its issuer,
//     audience and expiry; the nonce must match the cookie (stops ID token replay).
//
// The redirect URI is fixed from configuration, never taken from the request, so there is no
// open redirect. Rejected: hand-written token checks (signature and key rotation are easy to get
// wrong) and storing Google's tokens (the app needs only who the user is, once).
type auth struct {
	sealer    *sealer
	userIDKey []byte
	log       *slog.Logger
	pages     *pages // set by New once the templates are loaded

	// nil when sign-in is not configured, which only -dev allows
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
}

func newAuth(ctx context.Context, cfg Config, log *slog.Logger) (*auth, error) {
	s, err := newSealer(cfg.SessionKey)
	if err != nil {
		return nil, err
	}
	if len(cfg.UserIDKey) < 32 {
		return nil, errors.New("user ID key must be at least 32 bytes")
	}
	a := &auth{sealer: s, userIDKey: cfg.UserIDKey, log: log}
	if cfg.Google == nil {
		return a, nil
	}
	if cfg.Google.ClientID == "" || cfg.Google.ClientSecret == "" {
		return nil, errors.New("google client ID and secret are required")
	}
	issuer := cfg.Google.IssuerURL
	if issuer == "" {
		issuer = googleIssuer
	}
	a.client = &http.Client{Timeout: 10 * time.Second}
	// go-oidc keeps this context to fetch Google's signing keys when they rotate, so it must
	// outlive startup.
	provider, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), a.client), issuer)
	if err != nil {
		return nil, err
	}
	a.oauth = &oauth2.Config{
		ClientID:     cfg.Google.ClientID,
		ClientSecret: cfg.Google.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  strings.TrimSuffix(cfg.PublicURL, "/") + "/auth/google/callback",
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	a.verifier = provider.Verifier(&oidc.Config{ClientID: cfg.Google.ClientID})
	return a, nil
}

type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"x"`
}

func (a *auth) notConfigured(w http.ResponseWriter, r *http.Request) bool {
	if a.oauth == nil {
		a.pages.error(w, r, http.StatusServiceUnavailable, "Sign-in is off", "Sign-in is not configured on this server. The samples still work.")
		return true
	}
	return false
}

func (a *auth) login(w http.ResponseWriter, r *http.Request) {
	if a.notConfigured(w, r) {
		return
	}
	ls := loginState{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(),
		Expires: time.Now().Add(loginTTL).Unix()}
	value, err := a.sealer.seal(loginCookie, ls)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	setCookie(w, loginCookie, value, loginTTL)
	http.Redirect(w, r, a.oauth.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)), http.StatusFound)
}

func (a *auth) callback(w http.ResponseWriter, r *http.Request) {
	if a.notConfigured(w, r) {
		return
	}
	var ls loginState
	c, err := r.Cookie(loginCookie)
	clearCookie(w, loginCookie) // one callback per sign-in attempt
	if err != nil || a.sealer.open(loginCookie, c.Value, &ls) != nil || time.Now().Unix() > ls.Expires {
		a.reject(w, r, "Sign-in expired or was started in another browser. Start again from the first page.", "no valid login cookie")
		return
	}
	q := r.URL.Query()
	if q.Get("error") != "" {
		a.reject(w, r, "Sign-in was cancelled.", "provider returned an error")
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(ls.State)) != 1 {
		a.reject(w, r, "Sign-in could not be verified. Start again from the first page.", "state mismatch")
		return
	}

	ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), oauth2.HTTPClient, a.client), 10*time.Second)
	defer cancel()
	tok, err := a.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		a.reject(w, r, "Sign-in could not be verified. Start again from the first page.", "code exchange failed")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		a.reject(w, r, "Sign-in could not be verified. Start again from the first page.", "ID token rejected")
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(ls.Nonce)) != 1 {
		a.reject(w, r, "Sign-in could not be verified. Start again from the first page.", "nonce mismatch")
		return
	}
	var claims struct{ Email, Name string }
	if err := idt.Claims(&claims); err != nil {
		a.reject(w, r, "Sign-in could not be verified. Start again from the first page.", "unreadable claims")
		return
	}

	// The email is not used to identify the user, so it need not be verified.
	s := session{UserID: a.userID(idt.Subject), Name: claims.Name, Email: claims.Email,
		Expires: time.Now().Add(sessionTTL).Unix()}
	value, err := a.sealer.seal(sessionCookie, s)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	setCookie(w, sessionCookie, value, sessionTTL)
	a.log.Info("signed in", "user", s.UserID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// reject logs why, never the token, code or cookie (WS10).
func (a *auth) reject(w http.ResponseWriter, r *http.Request, msg, reason string) {
	a.log.Warn("sign-in rejected", "reason", reason)
	a.pages.renderStatus(w, r, http.StatusBadRequest, "error.html", errorPage{
		Status: http.StatusBadRequest, Title: "Sign-in failed", Message: msg, SignIn: true})
}

// userID is an HMAC of Google's subject: stable per user, but it cannot be reversed or linked to
// the Google account without the key.
func (a *auth) userID(sub string) string {
	m := hmac.New(sha256.New, a.userIDKey)
	m.Write([]byte(sub))
	return hex.EncodeToString(m.Sum(nil))
}

// logout clears the cookie. The session is stateless, so a copy of the cookie stays valid until
// it expires (accepted, decisions W5).
func logout(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
