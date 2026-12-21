// Package web serves the Warden web app: pages rendered from embedded templates, and later
// the /v1 API. It is internal because nothing outside this module should build on it.
package web

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"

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
	// Dev turns off the origin check, for running locally without Cloudflare.
	Dev bool
}

// New returns the app's handler. Outside dev mode it refuses to start without an origin secret,
// so a missing parameter cannot leave the function URL open. engine is the compiled imported
// rules, shared by all requests so they compile once per instance.
func New(cfg Config, engine *trivy.Engine, log *slog.Logger) (http.Handler, error) {
	if !cfg.Dev && len(cfg.OriginSecret) < minSecretLen {
		return nil, fmt.Errorf("origin secret must be at least %d bytes; use -dev to run without Cloudflare", minSecretLen)
	}
	if engine == nil {
		return nil, fmt.Errorf("imported rules are required")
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
	mux.HandleFunc("GET /{$}", p.handler("index.html"))
	mux.HandleFunc("GET /demo", d.handler(p))
	mux.HandleFunc("GET /demo/{sample}", d.handler(p))
	mux.HandleFunc("GET /healthz", healthz)
	mux.Handle("GET /static/{name}", a)

	var h http.Handler = mux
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
