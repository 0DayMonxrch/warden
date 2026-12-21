// Command warden-web serves the Warden web app. On Lambda, Lambda Web Adapter forwards each
// request to it as plain HTTP on port 8080, so it runs the same way locally.
package main

import (
	"context"
	"errors"
	"flag"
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
	flag.Parse()

	// Production secrets come from Parameter Store, added with report storage. Until then only
	// -dev can start, and web.New refuses an empty origin secret.
	cfg := web.Config{Dev: *dev}
	if *dev {
		logger.Warn("dev mode: origin check is off")
	}
	// The embedded rules only: the server never downloads rules (WS15).
	engine, err := trivy.LoadEmbedded()
	if err != nil {
		return err
	}
	h, err := web.New(cfg, engine, logger)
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
