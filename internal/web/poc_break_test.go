//go:build poc

package web

// Break-phase proofs of concept. Run: go test -tags poc -run PoC -v ./internal/web/
// Not part of the normal test run.

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func measure(t *testing.T, name string, f func() (int, int)) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { // sample the heap while the request runs
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapInuse)
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	start := time.Now()
	code, size := f()
	elapsed := time.Since(start)
	close(stop)
	<-done
	runtime.ReadMemStats(&after)
	t.Logf("%-38s status %d  response %6.1f MB  allocated %7.1f MB  peak heap %6.1f MB  time %v",
		name, code, float64(size)/1e6, float64(after.TotalAlloc-before.TotalAlloc)/1e6, float64(peak-before.HeapInuse)/1e6, elapsed.Round(time.Millisecond))
}

// H1, H2: worst-case 2 MB inputs through the page (HTML) and the API (JSON).
func TestPoCWorstCaseInputs(t *testing.T) {
	b := signedIn(t, slog.New(slog.DiscardHandler))
	pad := func(head, unit string) string {
		return head + strings.Repeat(unit, (maxFileSize-len(head))/len(unit))
	}
	inputs := map[string]struct{ typ, content string }{
		"blank lines Dockerfile": {"dockerfile", pad("FROM a\n", "\n")},
		"many RUN Dockerfile":    {"dockerfile", pad("FROM a\n", "RUN a\n")},
	}
	for name, in := range inputs {
		for _, path := range []string{"/scan", "/v1/scans"} {
			measure(t, name+" "+path, func() (int, int) {
				rec := b.do(multipartScan(t, path, map[string]string{"type": in.typ, "content": in.content}, "", nil))
				return rec.Code, rec.Body.Len()
			})
		}
		// fresh user so the rate limit does not end the run
		b = signedIn(t, slog.New(slog.DiscardHandler))
	}
}

// Sizing the fix: the same attacks at a line cap.
func TestPoCAtLineCap(t *testing.T) {
	for _, n := range []int{5000, 10000} {
		b := signedIn(t, slog.New(slog.DiscardHandler))
		for name, content := range map[string]string{
			"RUN": "FROM a\n" + strings.Repeat("RUN a\n", n-1),
			"ENV": "FROM a\n" + strings.Repeat("ENV A=b C=d E=f G=h\n", n-1),
		} {
			measure(t, fmt.Sprintf("%d lines %s /scan", n, name), func() (int, int) {
				rec := b.do(multipartScan(t, "/scan", map[string]string{"type": "dockerfile", "content": content}, "", nil))
				return rec.Code, rec.Body.Len()
			})
		}
	}
}

// H4: the file name is cut at 255 bytes, which can split a UTF-8 character.
func TestPoCNameTruncation(t *testing.T) {
	name := cleanName(strings.Repeat("a", 254)+"é.Dockerfile", "x")
	t.Logf("valid UTF-8 after cut: %v", utf8.ValidString(name))
}

var _ = http.StatusOK

// After a timeout, how long does the scan keep running (holding CPU and its slot)?
func TestPoCWorkAfterTimeout(t *testing.T) {
	s := newScanner(newTestRules(t), slog.New(slog.DiscardHandler))
	s.timeout = 2 * time.Second
	release, _ := s.acquire("u")
	data := []byte("FROM a\n" + strings.Repeat("RUN a\n", 5000))
	start := time.Now()
	_, err := s.run(t.Context(), "u", scanInput{Name: "Dockerfile", Type: "dockerfile", Data: data}, release)
	t.Logf("response after %v: %v", time.Since(start).Round(time.Millisecond), err)
	for len(s.slots) > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("work stopped after %v", time.Since(start).Round(time.Millisecond))
}
