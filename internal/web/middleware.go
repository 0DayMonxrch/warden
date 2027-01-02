package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net/http"
)

// OriginHeader carries the secret that Cloudflare adds to every request (deploy/cloudflare/worker.js).
// Cloudflare sets it, overwriting any value a client sent.
const OriginHeader = "X-Warden-Origin"

// requireOrigin rejects requests without Cloudflare's secret header (W9, WS8). The Lambda
// function URL is public, so without this check anyone could call it directly and skip
// Cloudflare's rate limit.
//
// Both values are hashed before comparing: subtle.ConstantTimeCompare returns at once when the
// lengths differ, which would leak the secret's length. Hashing makes every comparison 32 bytes.
func requireOrigin(next http.Handler, secret string, log *slog.Logger) http.Handler {
	want := sha256.Sum256([]byte(secret))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256([]byte(r.Header.Get(OriginHeader)))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			log.Warn("rejected request without origin secret", "method", r.Method)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Header.Del(OriginHeader) // no later handler or log line can echo it
		next.ServeHTTP(w, r)
	})
}

// csp allows only same-origin scripts, styles and images, and no inline code, so text from a
// scanned file cannot run even if it escaped html/template (WS4).
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// securityHeaders sets headers on every response, rejected ones included. Pages are not cached;
// the asset handler overrides Cache-Control for its hashed files.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
