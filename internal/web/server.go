// Package web serves the Warden web app: pages rendered from embedded templates, and later
// the /v1 API. It is internal because nothing outside this module should build on it.
package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/0DayMonxrch/warden/pkg/trivy"
)

// RepoURL is linked from every page (W10).
const RepoURL = "https://github.com/0DayMonxrch/warden"

// minSecretLen is 32 bytes: a guessable origin secret would let anyone bypass Cloudflare.
const minSecretLen = 32

// Config is validated by New. Secrets are read by the caller at startup, never from requests.
type Config struct {
	// OriginSecret is the value Cloudflare adds to every request in OriginHeader.
	OriginSecret string
	// Dev turns off the origin check and allows running without Google or HTTPS, locally.
	Dev bool
	// PublicURL is the origin users see, such as https://warden.dibyadipan.me. The sign-in
	// redirect URI and the trusted origin for CSRF checks derive from it.
	PublicURL string
	// SessionKey (32 bytes) encrypts cookies; UserIDKey (32 bytes or more) derives user IDs.
	SessionKey, UserIDKey []byte
	// Google is the sign-in client. Only -dev may leave it nil.
	Google *GoogleConfig
}

func (cfg Config) validate() error {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("public URL %q must be a scheme and host, such as https://warden.example", cfg.PublicURL)
	}
	if cfg.Dev {
		return nil
	}
	if len(cfg.OriginSecret) < minSecretLen {
		return fmt.Errorf("origin secret must be at least %d bytes; use -dev to run without Cloudflare", minSecretLen)
	}
	if u.Scheme != "https" {
		return errors.New("public URL must use https outside -dev: session cookies are Secure")
	}
	if cfg.Google == nil {
		return errors.New("google sign-in must be configured outside -dev")
	}
	return nil
}

// New returns the app's handler. Outside dev mode it refuses to start without an origin secret
// or sign-in, so a missing parameter cannot leave the function URL open. engine is the compiled
// imported rules, shared by all requests so they compile once per instance. ctx bounds startup
// and Google discovery.
func New(ctx context.Context, cfg Config, engine *trivy.Engine, log *slog.Logger) (http.Handler, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if engine == nil {
		return nil, fmt.Errorf("imported rules are required")
	}
	auth, err := newAuth(ctx, cfg, log)
	if err != nil {
		return nil, fmt.Errorf("sign-in: %w", err)
	}
	d, err := newDemo(engine)
	if err != nil {
		return nil, err
	}
	a, err := newAssets(staticFS)
	if err != nil {
		return nil, err
	}
	p, err := newPages(templateFS, a, log)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", d.index(p))
	mux.HandleFunc("GET /demo", d.handler(p))
	mux.HandleFunc("GET /demo/{sample}", d.handler(p))
	mux.HandleFunc("GET /healthz", healthz)
	mux.Handle("GET /static/{name}", a)
	mux.HandleFunc("GET /auth/google/login", auth.login)
	mux.HandleFunc("GET /auth/google/callback", auth.callback)
	mux.HandleFunc("POST /auth/logout", logout)
	mux.HandleFunc("GET /v1/me", requireUser(me))
	auth.pages = p

	sc := newScanner(engine, log)
	mux.HandleFunc("POST /v1/scans", requireUser(sc.apiScan))
	mux.HandleFunc("GET /scan", p.requireUser(sc.form(p)))
	mux.HandleFunc("POST /scan", p.requireUser(sc.submit(p)))

	mux.HandleFunc("/v1/", apiNotFound)
	mux.HandleFunc("/", p.notFound)

	// CSRF (WS5): state-changing requests must come from this site. Behind Cloudflare the Host
	// header is the function URL's, so the public origin is trusted explicitly; browsers that
	// send Sec-Fetch-Site are checked without it. SameSite=Lax cookies are the second layer.
	cop := http.NewCrossOriginProtection()
	if err := cop.AddTrustedOrigin(strings.TrimSuffix(cfg.PublicURL, "/")); err != nil {
		return nil, err
	}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			writeError(w, http.StatusForbidden, "cross_origin", "Cross-site requests are not allowed.")
			return
		}
		p.error(w, r, http.StatusForbidden, "Request blocked", "This form was sent from another site. Go back to Warden and try again.")
	}))
	var h http.Handler = cop.Handler(auth.sessions(mux))
	if !cfg.Dev {
		h = requireOrigin(h, cfg.OriginSecret, log)
	}
	return securityHeaders(h), nil
}

// healthz is the deploy smoke test. New has already loaded every template and asset, compiled
// the rules and scanned the demo samples.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}
