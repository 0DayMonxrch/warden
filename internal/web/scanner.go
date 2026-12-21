package web

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/rules"
	"github.com/0DayMonxrch/warden/pkg/scan"
	"github.com/0DayMonxrch/warden/pkg/trivy"
)

// Limits from the design (L1 to L3).
const (
	maxFileSize        = 2 << 20 // L1
	maxConcurrentScans = 10      // L3; Lambda's reserved concurrency is the outer bound
	rateLimit          = 10      // L2: scans per user per window
	rateWindow         = 10 * time.Minute
	busyRetryAfter     = 5 * time.Second
)

var (
	errBusy        = errors.New("too many scans are running")
	errTooLarge    = errors.New("file is larger than 2 MB")
	errScanTimeout = errors.New("scan took longer than 20 seconds")
)

// rateLimitedError carries how long until the user's next scan is allowed.
type rateLimitedError struct{ retryAfter time.Duration }

func (e *rateLimitedError) Error() string { return "scan rate limit reached" }

// inputError is a file the user can fix: no parser accepts it, or the form is wrong.
type inputError struct {
	code string // "unparseable" or "invalid_input"
	err  error
}

func (e *inputError) Error() string { return e.err.Error() }

type scanInput struct {
	Name, Type string
	Data       []byte
	Pasted     bool
}

type scanResult struct {
	File   string
	Lines  []line
	Report *report.Report
}

// scanner runs uploaded files through the same parser and rules as the CLI (W2). Files are held
// in memory only and never written or logged (G4, WS1, WS10).
type scanner struct {
	engine  *trivy.Engine
	slots   chan struct{} // one per running scan (L3)
	limiter *limiter
	log     *slog.Logger
	timeout time.Duration
}

func newScanner(engine *trivy.Engine, log *slog.Logger) *scanner {
	return &scanner{
		engine:  engine,
		slots:   make(chan struct{}, maxConcurrentScans),
		limiter: newLimiter(rateLimit, rateWindow),
		log:     log,
		timeout: scanTimeout,
	}
}

// acquire takes a scan slot and one of the user's scans, before the body is read, so a refused
// request costs almost nothing. Over the cap it refuses at once rather than queueing: a queue
// would hold requests open until Lambda's own timeout. The caller must call release once, or
// pass it to run.
func (s *scanner) acquire(userID string) (release func(), err error) {
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, errBusy
	}
	release = sync.OnceFunc(func() { <-s.slots })
	if ok, retry := s.limiter.allow(userID, time.Now()); !ok {
		release()
		return nil, &rateLimitedError{retryAfter: retry}
	}
	return release, nil
}

type outcome struct {
	res *scanResult
	err error
}

// run parses and scans in a goroutine that owns the slot and frees it when the work stops. On
// timeout the caller returns at once, but the slot stays taken until the goroutine finishes, so
// the cap limits real CPU use, not just open requests. The goroutine ends on its own: Run stops
// on the context, and the parsers have their own size and depth limits.
func (s *scanner) run(ctx context.Context, userID string, in scanInput, release func()) (*scanResult, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	start := time.Now()
	done := make(chan outcome, 1) // buffered: the goroutine never blocks after a timeout
	go func() {
		defer release()
		done <- s.scan(ctx, in)
	}()

	var o outcome
	select {
	case o = <-done:
	case <-ctx.Done():
		o.err = errScanTimeout
	}
	attrs := []any{"user", userID, "bytes", len(in.Data), "duration_ms", time.Since(start).Milliseconds()}
	if o.err != nil {
		s.log.Info("scan", append(attrs, "result", "rejected", "reason", reason(o.err))...)
		return nil, o.err
	}
	sum := o.res.Report.Summary
	s.log.Info("scan", append(attrs, "type", o.res.Report.TargetType, "result", "ok",
		"findings", sum.Total, "critical", sum.Critical, "high", sum.High)...)
	return o.res, nil
}

func (s *scanner) scan(ctx context.Context, in scanInput) outcome {
	sc, err := scan.Parse(in.Name, in.Data, in.Type)
	if err != nil {
		return outcome{err: &inputError{code: "unparseable", err: err}}
	}
	rep, err := scan.Run(ctx, sc, s.engine)
	if err != nil {
		if ctx.Err() != nil {
			return outcome{err: errScanTimeout}
		}
		return outcome{err: err}
	}
	return outcome{res: &scanResult{File: in.Name, Lines: newLines(in.Data, rep.Findings, false), Report: rep}}
}

// reason names an error for the log without its message, which can quote the file.
func reason(err error) string {
	var ie *inputError
	switch {
	case errors.As(err, &ie):
		return ie.code
	case errors.Is(err, errScanTimeout):
		return "timeout"
	default:
		return "internal"
	}
}

// newLines splits a file for display and marks the lines findings point at. notes marks the
// "# want:" annotations in demo samples.
func newLines(data []byte, findings []rules.Finding, notes bool) []line {
	flagged := map[int]bool{}
	for _, f := range findings {
		flagged[f.Line] = true
	}
	var lines []line
	for i, text := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		lines = append(lines, line{N: i + 1, Text: text, Flagged: flagged[i+1],
			Note: notes && strings.HasPrefix(text, "# want")})
	}
	return lines
}

// limiter allows n events per sliding window per key. It holds only within one Lambda
// instance, so a user can get n per instance; Cloudflare's rate limit and the concurrency cap
// bound the total (accepted in the design, section 7).
type limiter struct {
	n      int
	window time.Duration

	mu        sync.Mutex
	hits      map[string][]time.Time // guarded by mu; each slice holds at most n times
	lastSweep time.Time              // guarded by mu
}

func newLimiter(n int, window time.Duration) *limiter {
	return &limiter{n: n, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > l.window { // drop idle users so the map cannot grow forever
		for k, times := range l.hits {
			if now.Sub(times[len(times)-1]) > l.window {
				delete(l.hits, k)
			}
		}
		l.lastSweep = now
	}
	times := l.hits[key]
	for len(times) > 0 && now.Sub(times[0]) >= l.window {
		times = times[1:]
	}
	if len(times) >= l.n {
		l.hits[key] = times
		return false, l.window - now.Sub(times[0])
	}
	l.hits[key] = append(times, now)
	return true, 0
}
