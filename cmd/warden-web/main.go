// Command warden-web serves the Warden web app. On Lambda, Lambda Web Adapter forwards each
// request to it as plain HTTP on port 8080, so it runs the same way locally.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/0DayMonxrch/warden/internal/web"
	"github.com/0DayMonxrch/warden/pkg/trivy"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	dev := flag.Bool("dev", false, "run without Cloudflare: turns off the origin check (local use only)")
	publicURL := flag.String("public-url", "http://localhost:8080", "origin users see; sign-in redirects to it")
	googleFile := flag.String("dev-google", "", "with -dev: Google OAuth client JSON, as Google Cloud Console downloads it")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var cfg web.Config
	var err error
	if *dev {
		if cfg, err = devConfig(*publicURL, *googleFile); err != nil {
			return err
		}
		logger.Warn("dev mode: origin check is off, keys are random per start", "sign_in", cfg.Google != nil)
	} else {
		// Lambda runs the binary without flags: everything comes from its environment and
		// Parameter Store.
		loadCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		store, err := newSSMStore(loadCtx)
		if err == nil {
			cfg, err = prodConfig(loadCtx, os.Getenv, store)
		}
		cancel()
		if err != nil {
			return fmt.Errorf("load configuration: %w", err)
		}
		logger.Info("configuration loaded", "public_url", cfg.PublicURL)
	}
	// The embedded rules only: the server never downloads rules (WS15).
	engine, err := trivy.LoadEmbedded()
	if err != nil {
		return err
	}
	h, err := web.New(ctx, cfg, engine, logger)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second, // above the 20 s scan limit
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errc := make(chan error, 1) // owned by the ListenAndServe goroutine, which ends on Shutdown
	go func() { errc <- srv.ListenAndServe() }()
	logger.Info("listening", "addr", *addr)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// devConfig makes throwaway keys, so a restart signs everyone out and nothing local needs
// protecting except the Google client file.
func devConfig(publicURL, googleFile string) (web.Config, error) {
	cfg := web.Config{Dev: true, PublicURL: publicURL, SessionKey: make([]byte, 32), UserIDKey: make([]byte, 32)}
	_, _ = rand.Read(cfg.SessionKey)
	_, _ = rand.Read(cfg.UserIDKey)
	if googleFile != "" {
		g, err := readGoogleClient(googleFile)
		if err != nil {
			return cfg, err
		}
		cfg.Google = g
	}
	return cfg, nil
}

// readGoogleClient reads a web OAuth client file. It refuses files other users can read: the
// file holds the client secret. Rejected: environment variables, which show in process listings.
func readGoogleClient(path string) (*web.GoogleConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users; run chmod 600 on it", path)
	}
	var file struct {
		Web struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"web"`
	}
	if err := json.NewDecoder(f).Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if file.Web.ClientID == "" || file.Web.ClientSecret == "" {
		return nil, fmt.Errorf("%s is not a web application OAuth client", path)
	}
	return &web.GoogleConfig{ClientID: file.Web.ClientID, ClientSecret: file.Web.ClientSecret}, nil
}
