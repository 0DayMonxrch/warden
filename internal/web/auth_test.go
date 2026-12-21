package web

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// browser keeps cookies between requests, as a browser would for one site.
type browser struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]*http.Cookie
}

func newBrowser(t *testing.T, h http.Handler) *browser {
	return &browser{t: t, h: h, cookies: map[string]*http.Cookie{}}
}

func (b *browser) do(req *http.Request) *httptest.ResponseRecorder {
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return rec
}

func (b *browser) get(path string) *httptest.ResponseRecorder {
	return b.do(httptest.NewRequest(http.MethodGet, path, nil))
}

// signIn runs the sign-in flow. edit changes the ID token's claims.
func signIn(t *testing.T, edit func(map[string]any)) (*browser, *httptest.ResponseRecorder) {
	t.Helper()
	idp := newFakeIDP(t)
	h := newTestServer(t, Config{Dev: true, Google: &GoogleConfig{ClientID: "client-id", ClientSecret: "s", IssuerURL: idp.URL}})
	b := newBrowser(t, h)
	login := b.get("/auth/google/login")
	if login.Code != http.StatusFound {
		t.Fatalf("login: got %d", login.Code)
	}
	q := idp.authorize(t, login.Header().Get("Location"), edit)
	return b, b.get("/auth/google/callback?" + q.Encode())
}

func TestSignIn(t *testing.T) {
	b, cb := signIn(t, nil)
	if cb.Code != http.StatusSeeOther {
		t.Fatalf("callback: got %d: %s", cb.Code, cb.Body)
	}
	if _, ok := b.cookies[loginCookie]; ok {
		t.Error("login cookie kept after sign-in")
	}
	c, ok := b.cookies[sessionCookie]
	if !ok {
		t.Fatal("no session cookie")
	}
	// WS7: encrypted, HttpOnly, Secure, SameSite=Lax, 6 hours.
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != int(sessionTTL.Seconds()) ||
		c.Path != "/" || strings.Contains(c.Value, "example.com") {
		t.Errorf("session cookie: %+v", c)
	}

	me := b.get("/v1/me")
	var got struct {
		User struct{ ID, Name, Email string } `json:"user"`
	}
	if err := json.NewDecoder(me.Body).Decode(&got); err != nil || me.Code != http.StatusOK {
		t.Fatalf("/v1/me: %d %v", me.Code, err)
	}
	// The ID is derived from Google's sub, never the sub itself.
	if got.User.Email != "user@example.com" || got.User.ID == "" || strings.Contains(got.User.ID, "google-user-1") {
		t.Errorf("/v1/me: %+v", got.User)
	}
	if !strings.Contains(b.get("/").Body.String(), "Test User") {
		t.Error("page does not show the signed-in user")
	}
}

// WS6: the callback rejects anything that does not match the sign-in this browser started.
func TestSignInRejects(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"wrong nonce":    func(c map[string]any) { c["nonce"] = "other" },
		"wrong audience": func(c map[string]any) { c["aud"] = "another-app" },
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example" },
		"expired token":  func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
	} {
		b, cb := signIn(t, edit)
		if cb.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d", name, cb.Code)
		}
		if _, ok := b.cookies[sessionCookie]; ok {
			t.Errorf("%s: session created", name)
		}
	}
}

func TestCallbackRejectsForgedState(t *testing.T) {
	idp := newFakeIDP(t)
	h := newTestServer(t, Config{Dev: true, Google: &GoogleConfig{ClientID: "client-id", ClientSecret: "s", IssuerURL: idp.URL}})
	b := newBrowser(t, h)
	q := idp.authorize(t, b.get("/auth/google/login").Header().Get("Location"), nil)

	// Login CSRF: an attacker's code and state arrive in a browser that did not start sign-in.
	if got := newBrowser(t, h).get("/auth/google/callback?" + q.Encode()).Code; got != http.StatusBadRequest {
		t.Errorf("no login cookie: got %d", got)
	}
	q.Set("state", "forged")
	if got := b.get("/auth/google/callback?" + q.Encode()).Code; got != http.StatusBadRequest {
		t.Errorf("wrong state: got %d", got)
	}
}

// A cookie the server did not seal, or sealed for another purpose, is no session.
func TestSessionCookieIntegrity(t *testing.T) {
	cfg := testConfig(t, Config{Dev: true})
	h := newTestServer(t, cfg)
	s, err := newSealer(cfg.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	valid := session{UserID: "u1", Name: "n", Email: "e", Expires: time.Now().Add(time.Hour).Unix()}
	good, _ := s.seal(sessionCookie, valid)
	wrongPurpose, _ := s.seal(loginCookie, valid)
	expired, _ := s.seal(sessionCookie, session{UserID: "u1", Expires: time.Now().Add(-time.Second).Unix()})
	other, _ := mustSealer(t, strings.Repeat("x", 32)).seal(sessionCookie, valid)

	for name, tt := range map[string]struct {
		value string
		want  int
	}{
		"valid":         {good, http.StatusOK},
		"tampered":      {good[:len(good)-2] + "AA", http.StatusUnauthorized},
		"login cookie":  {wrongPurpose, http.StatusUnauthorized},
		"expired (W11)": {expired, http.StatusUnauthorized},
		"other key":     {other, http.StatusUnauthorized},
		"garbage":       {"not-base64!", http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tt.value})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("%s: got %d, want %d", name, rec.Code, tt.want)
		}
	}
}

func mustSealer(t *testing.T, key string) *sealer {
	s, err := newSealer([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// API errors use one schema.
func TestUnauthorizedJSON(t *testing.T) {
	rec := get(newTestServer(t, Config{Dev: true}), "/v1/me", "")
	var body struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil || rec.Code != http.StatusUnauthorized ||
		body.Error.Code != "unauthenticated" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Errorf("got %d %+v %v", rec.Code, body, err)
	}
}

// WS5: a cross-site form cannot sign the user out; the app's own form can.
func TestLogout(t *testing.T) {
	b, _ := signIn(t, nil)
	cross := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	cross.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	for _, c := range b.cookies {
		cross.AddCookie(c)
	}
	b.h.ServeHTTP(rec, cross)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site logout: got %d", rec.Code)
	}

	out := b.do(httptest.NewRequest(http.MethodPost, "/auth/logout", nil))
	if out.Code != http.StatusSeeOther {
		t.Errorf("logout: got %d", out.Code)
	}
	if _, ok := b.cookies[sessionCookie]; ok {
		t.Error("session cookie not cleared")
	}
	if got := b.get("/v1/me").Code; got != http.StatusUnauthorized {
		t.Errorf("/v1/me after logout: got %d", got)
	}
}

// Behind Cloudflare the Host header is the function URL, so the public origin must be trusted
// explicitly for browsers that send Origin but not Sec-Fetch-Site.
func TestLogoutFromPublicOrigin(t *testing.T) {
	h := newTestServer(t, Config{OriginSecret: testSecret})
	req := httptest.NewRequest(http.MethodPost, "https://abc.lambda-url.ap-south-1.on.aws/auth/logout", nil)
	req.Header.Set(OriginHeader, testSecret)
	req.Header.Set("Origin", testPublicURL)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Errorf("got %d", rec.Code)
	}
}

// In dev without a Google client, the demo works and sign-in says why it does not.
func TestDevWithoutGoogle(t *testing.T) {
	cfg := testConfig(t, Config{Dev: true})
	cfg.Google = nil
	h, err := New(t.Context(), cfg, newTestRules(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if got := get(h, "/auth/google/login", "").Code; got != http.StatusServiceUnavailable {
		t.Errorf("login: got %d", got)
	}
	if got := get(h, "/demo", "").Code; got != http.StatusOK {
		t.Errorf("demo: got %d", got)
	}
}
