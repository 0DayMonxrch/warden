package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/0DayMonxrch/warden/pkg/trivy"
)

// testRules compiles the embedded rules once for all tests.
var testRules = sync.OnceValues(trivy.LoadEmbedded)

func newTestRules(t *testing.T) *trivy.Engine {
	t.Helper()
	e, err := testRules()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

const (
	testSecret    = "0123456789abcdef0123456789abcdef"
	testPublicURL = "https://warden.test"
)

// testConfig fills what a test leaves empty with valid keys and a fake Google.
func testConfig(t *testing.T, cfg Config) Config {
	t.Helper()
	if cfg.PublicURL == "" {
		cfg.PublicURL = testPublicURL
	}
	if cfg.SessionKey == nil {
		cfg.SessionKey = []byte(strings.Repeat("s", 32))
	}
	if cfg.UserIDKey == nil {
		cfg.UserIDKey = []byte(strings.Repeat("u", 32))
	}
	if cfg.Google == nil {
		cfg.Google = &GoogleConfig{ClientID: "client-id", ClientSecret: "client-secret", IssuerURL: newFakeIDP(t).URL}
	}
	return cfg
}

func newTestServer(t *testing.T, cfg Config) http.Handler {
	t.Helper()
	h, err := New(t.Context(), testConfig(t, cfg), newTestRules(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func get(h http.Handler, path, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if origin != "" {
		req.Header.Set(OriginHeader, origin)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Production must not start with a missing or weak secret, or without sign-in.
func TestNewRejectsWeakConfig(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"no origin secret":    func(c *Config) { c.OriginSecret = "" },
		"short origin secret": func(c *Config) { c.OriginSecret = "short" },
		"short session key":   func(c *Config) { c.SessionKey = []byte("short") },
		"short user ID key":   func(c *Config) { c.UserIDKey = []byte("short") },
		"no Google":           func(c *Config) { c.Google = &GoogleConfig{} },
		"http public URL":     func(c *Config) { c.PublicURL = "http://warden.test" },
	} {
		cfg := testConfig(t, Config{OriginSecret: testSecret})
		edit(&cfg)
		if cfg.Google.ClientID == "" {
			cfg.Google = nil
		}
		if _, err := New(t.Context(), cfg, newTestRules(t), slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// W9: requests that did not come through Cloudflare are rejected, on every route.
func TestOriginCheck(t *testing.T) {
	h := newTestServer(t, Config{OriginSecret: testSecret})
	for _, path := range []string{"/", "/healthz", "/demo", "/auth/google/login", "/v1/me", "/no-such-page"} {
		for origin, want := range map[string]int{
			"":                          http.StatusForbidden,
			"wrong":                     http.StatusForbidden,
			testSecret + "x":            http.StatusForbidden,
			testSecret[:31]:             http.StatusForbidden,
			strings.ToUpper(testSecret): http.StatusForbidden,
		} {
			if got := get(h, path, origin).Code; got != want {
				t.Errorf("%s with %q: got %d, want %d", path, origin, got, want)
			}
		}
		if got := get(h, path, testSecret).Code; got == http.StatusForbidden {
			t.Errorf("%s with the secret: rejected", path)
		}
	}
}

func TestDevSkipsOriginCheck(t *testing.T) {
	h := newTestServer(t, Config{Dev: true})
	if got := get(h, "/healthz", "").Code; got != http.StatusOK {
		t.Errorf("got %d", got)
	}
}

// WS4: every response carries the headers, rejected ones included.
func TestSecurityHeaders(t *testing.T) {
	h := newTestServer(t, Config{OriginSecret: testSecret})
	for _, tt := range []struct{ path, origin string }{
		{"/", testSecret}, {"/no-such-page", testSecret}, {"/", ""},
	} {
		rec := get(h, tt.path, tt.origin)
		csp := rec.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "script-src 'self'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP %q lacks %q", tt.path, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: CSP allows inline code", tt.path)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options %q", tt.path, got)
		}
	}
}

// W10: every page links to the repository. Assets are referenced by their hashed name.
func TestIndexPage(t *testing.T) {
	h := newTestServer(t, Config{Dev: true})
	rec := get(h, "/", "")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `href="`+RepoURL+`"`) {
		t.Fatalf("got %d: %s", rec.Code, body)
	}
	start := strings.Index(body, `/static/app.`)
	if start < 0 {
		t.Fatal("no stylesheet")
	}
	path := body[start : start+strings.Index(body[start:], `"`)]
	css := get(h, path, "")
	if css.Code != http.StatusOK || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") ||
		!strings.Contains(css.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("%s: got %d %v", path, css.Code, css.Header())
	}
	if b, _ := io.ReadAll(css.Body); len(b) == 0 {
		t.Error("empty stylesheet")
	}
	if got := get(h, "/static/app.css", "").Code; got != http.StatusNotFound {
		t.Errorf("unhashed asset: got %d", got)
	}
}

// The stylesheet must point at the hashed font, or browsers keep a stale font for a year.
func TestAssetsRewriteCSSURLs(t *testing.T) {
	a, err := newAssets(staticFS)
	if err != nil {
		t.Fatal(err)
	}
	font, err := a.path("stencil.woff2")
	if err != nil {
		t.Fatal(err)
	}
	css, _ := a.path("app.css")
	h := newTestServer(t, Config{Dev: true})
	body := get(h, css, "").Body.String()
	if !strings.Contains(body, `url("`+font+`")`) || strings.Contains(body, `url("stencil.woff2")`) {
		t.Errorf("stylesheet does not reference %s", font)
	}
	if got := get(h, font, "").Header().Get("Content-Type"); got != "font/woff2" {
		t.Errorf("font content type %q", got)
	}
}
