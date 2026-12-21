package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/scan"
)

const dockerfile = "FROM python:latest\nENV API_TOKEN=x\nUSER root\n"

// signedIn returns a signed-in browser on a dev server that logs to log.
func signedIn(t *testing.T, log *slog.Logger) *browser {
	t.Helper()
	idp := newFakeIDP(t)
	cfg := testConfig(t, Config{Dev: true, Google: &GoogleConfig{ClientID: "client-id", ClientSecret: "s", IssuerURL: idp.URL}})
	h, err := New(t.Context(), cfg, newTestRules(t), log)
	if err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, h)
	q := idp.authorize(t, b.get("/auth/google/login").Header().Get("Location"), nil)
	if got := b.get("/auth/google/callback?" + q.Encode()).Code; got != http.StatusSeeOther {
		t.Fatalf("sign-in: got %d", got)
	}
	return b
}

func jsonScan(content string) *http.Request {
	body, _ := json.Marshal(map[string]string{"name": "Dockerfile", "content": content})
	req := httptest.NewRequest(http.MethodPost, "/v1/scans", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func multipartScan(t *testing.T, path string, fields map[string]string, fileName string, file []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if fileName != "" {
		fw, err := mw.CreateFormFile("file", fileName)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(file)
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func ruleLines(r *report.Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
	}
	slices.Sort(out)
	return out
}

// W2: the web app reports what the CLI reports for the same file.
func TestScanAPIMatchesCLI(t *testing.T) {
	data, err := os.ReadFile("../../testdata/samples/k8s.node-agent.yml")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scan.Parse("k8s.node-agent.yml", data, "auto")
	if err != nil {
		t.Fatal(err)
	}
	want, err := scan.Run(t.Context(), sc, newTestRules(t))
	if err != nil {
		t.Fatal(err)
	}

	b := signedIn(t, slog.New(slog.DiscardHandler))
	for name, req := range map[string]*http.Request{
		"upload": multipartScan(t, "/v1/scans", nil, "k8s.node-agent.yml", data),
		"paste":  multipartScan(t, "/v1/scans", map[string]string{"content": string(data), "type": "kubernetes"}, "", nil),
	} {
		rec := b.do(req)
		var got report.Report
		if err := json.NewDecoder(rec.Body).Decode(&got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %v", name, rec.Code, err)
		}
		if !slices.Equal(ruleLines(&got), ruleLines(want)) || len(got.Findings) == 0 {
			t.Errorf("%s: got %v, want %v", name, ruleLines(&got), ruleLines(want))
		}
	}
	if rec := b.do(jsonScan(dockerfile)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "RULE-002") {
		t.Errorf("json: got %d %s", rec.Code, rec.Body)
	}
}

func TestScanAPIRejects(t *testing.T) {
	b := signedIn(t, slog.New(slog.DiscardHandler))
	big := strings.Repeat("#", maxFileSize+1)
	text := func(ct, body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(body))
		req.Header.Set("Content-Type", ct)
		return req
	}
	for name, tt := range map[string]struct {
		req  *http.Request
		want int
		code string
	}{
		"upload over 2 MB (W3)": {multipartScan(t, "/v1/scans", nil, "Dockerfile", []byte(big)), http.StatusRequestEntityTooLarge, "too_large"},
		"paste over 2 MB":       {jsonScan(big), http.StatusRequestEntityTooLarge, "too_large"},
		"unparseable (W3)":      {multipartScan(t, "/v1/scans", map[string]string{"content": "just some text"}, "", nil), http.StatusUnprocessableEntity, "unparseable"},
		"broken YAML":           {multipartScan(t, "/v1/scans", map[string]string{"content": "a: [", "type": "compose"}, "", nil), http.StatusUnprocessableEntity, "unparseable"},
		"file and paste":        {multipartScan(t, "/v1/scans", map[string]string{"content": dockerfile}, "Dockerfile", []byte(dockerfile)), http.StatusUnprocessableEntity, "invalid_input"},
		"nothing":               {multipartScan(t, "/v1/scans", nil, "", nil), http.StatusUnprocessableEntity, "invalid_input"},
		"unknown type":          {multipartScan(t, "/v1/scans", map[string]string{"content": dockerfile, "type": "helm"}, "", nil), http.StatusUnprocessableEntity, "invalid_input"},
		"unknown field":         {text("application/json", `{"content":"FROM a","path":"/etc/passwd"}`), http.StatusBadRequest, "bad_request"},
		"wrong content type":    {text("text/plain", dockerfile), http.StatusUnsupportedMediaType, "unsupported_media_type"},
	} {
		rec := b.do(tt.req)
		var body struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&body)
		if rec.Code != tt.want || body.Error.Code != tt.code {
			t.Errorf("%s: got %d %q, want %d %q", name, rec.Code, body.Error.Code, tt.want, tt.code)
		}
	}
	if got := get(newTestServer(t, Config{Dev: true}), "/v1/scans", "").Code; got != http.StatusMethodNotAllowed && got != http.StatusNotFound {
		t.Errorf("GET /v1/scans: got %d", got)
	}
	anon := newBrowser(t, newTestServer(t, Config{Dev: true}))
	if got := anon.do(jsonScan(dockerfile)).Code; got != http.StatusUnauthorized {
		t.Errorf("signed out: got %d", got)
	}
}

// W6: over the per-user rate, scans get 429 with Retry-After.
func TestScanRateLimit(t *testing.T) {
	b := signedIn(t, slog.New(slog.DiscardHandler))
	for i := range rateLimit {
		if got := b.do(jsonScan(dockerfile)).Code; got != http.StatusOK {
			t.Fatalf("scan %d: got %d", i+1, got)
		}
	}
	rec := b.do(jsonScan(dockerfile))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Errorf("over the limit: got %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, time.Minute)
	now := time.Now()
	for i, tt := range []struct {
		key  string
		at   time.Duration
		want bool
	}{
		{"a", 0, true}, {"a", time.Second, true}, {"a", 2 * time.Second, false},
		{"b", 2 * time.Second, true}, // per user
		{"a", time.Minute + time.Second, true},
	} {
		ok, retry := l.allow(tt.key, now.Add(tt.at))
		if ok != tt.want || (!ok && retry <= 0) {
			t.Errorf("%d: got %v %v", i, ok, retry)
		}
	}
}

// W6: at the concurrency cap, scans are refused rather than queued.
func TestScannerBusy(t *testing.T) {
	s := newScanner(newTestRules(t), slog.New(slog.DiscardHandler))
	var releases []func()
	for i := range maxConcurrentScans {
		release, err := s.acquire(fmt.Sprintf("user-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	if _, err := s.acquire("another"); err != errBusy {
		t.Errorf("got %v, want errBusy", err)
	}
	releases[0]()
	if _, err := s.acquire("another"); err != nil {
		t.Errorf("after release: %v", err)
	}
}

// A scan that runs too long fails, and its slot is freed only once the work stops.
func TestScanTimeout(t *testing.T) {
	s := newScanner(newTestRules(t), slog.New(slog.DiscardHandler))
	s.timeout = time.Nanosecond
	release, err := s.acquire("u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.run(t.Context(), "u", scanInput{Name: "Dockerfile", Data: []byte(dockerfile)}, release); err != errScanTimeout {
		t.Errorf("got %v, want errScanTimeout", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(s.slots) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(s.slots) != 0 {
		t.Error("slot never freed")
	}
}

// Concurrent scans share one compiled engine (run with -race).
func TestConcurrentScans(t *testing.T) {
	b := signedIn(t, slog.New(slog.DiscardHandler))
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range maxConcurrentScans {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			req := jsonScan(dockerfile)
			for _, c := range b.cookies {
				req.AddCookie(c)
			}
			b.h.ServeHTTP(rec, req)
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[http.StatusOK] == 0 || codes[http.StatusOK]+codes[http.StatusServiceUnavailable] != maxConcurrentScans {
		t.Errorf("got %v", codes)
	}
}

// W3, W8: uploads never reach the disk, and file content never reaches the logs.
func TestUploadNotStoredOrLogged(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var logs bytes.Buffer
	b := signedIn(t, slog.New(slog.NewJSONHandler(&logs, nil)))
	const marker = "SECRET-MARKER-5f2c"
	file := []byte("FROM alpine\nENV TOKEN=" + marker + "\n" + strings.Repeat("# "+strings.Repeat("p", 1000)+"\n", 1500))
	if rec := b.do(multipartScan(t, "/v1/scans", nil, "Dockerfile", file)); rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("upload written to disk: %v", entries)
	}
	if strings.Contains(logs.String(), marker) {
		t.Error("file content in logs")
	}
	if !strings.Contains(logs.String(), `"msg":"scan"`) {
		t.Errorf("scan not logged: %s", logs.String())
	}
}

func TestScanPages(t *testing.T) {
	anon := newBrowser(t, newTestServer(t, Config{Dev: true}))
	if rec := anon.get("/scan"); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `href="/auth/google/login"`) {
		t.Errorf("signed out: got %d", rec.Code)
	}

	b := signedIn(t, slog.New(slog.DiscardHandler))
	form := b.get("/scan")
	if form.Code != http.StatusOK || !strings.Contains(form.Body.String(), "Do not upload real secrets") { // G6
		t.Errorf("form: got %d", form.Code)
	}
	evil := dockerfile + "LABEL x=\"<script>alert(1)</script>\"\n"
	res := b.do(multipartScan(t, "/scan", map[string]string{"content": evil}, "", nil))
	body := res.Body.String()
	if res.Code != http.StatusOK || !strings.Contains(body, "RULE-002") || !strings.Contains(body, `data-source`) {
		t.Errorf("result: got %d", res.Code)
	}
	if strings.Contains(body, "<script>alert") { // W5
		t.Error("file content not escaped")
	}
	bad := b.do(multipartScan(t, "/scan", map[string]string{"content": "just text"}, "", nil))
	if bad.Code != http.StatusUnprocessableEntity || !strings.Contains(bad.Body.String(), "<form") {
		t.Errorf("unparseable: got %d", bad.Code)
	}
}

// Browsers get a page for errors; the API keeps its JSON.
func TestErrorPages(t *testing.T) {
	h := newTestServer(t, Config{Dev: true})
	page := get(h, "/no-such-page", "")
	if page.Code != http.StatusNotFound || !strings.HasPrefix(page.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(page.Body.String(), RepoURL) {
		t.Errorf("page 404: got %d %s", page.Code, page.Header().Get("Content-Type"))
	}
	api := get(h, "/v1/no-such-thing", "")
	if api.Code != http.StatusNotFound || !strings.HasPrefix(api.Header().Get("Content-Type"), "application/json") {
		t.Errorf("API 404: got %d %s", api.Code, api.Header().Get("Content-Type"))
	}
	_, cb := signIn(t, func(c map[string]any) { c["nonce"] = "x" })
	if !strings.HasPrefix(cb.Header().Get("Content-Type"), "text/html") {
		t.Errorf("sign-in failure: %s", cb.Header().Get("Content-Type"))
	}
}

// Users get a plain sentence about what is wrong, not the CLI's flags or a parser's trace.
func TestScanErrorMessagesArePlain(t *testing.T) {
	b := signedIn(t, slog.New(slog.DiscardHandler))
	for name, tt := range map[string]struct{ typ, content, want string }{
		"unknown":    {"", "heloo", "does not look like a Dockerfile, Docker Compose file or Kubernetes manifest"},
		"dockerfile": {"dockerfile", "hellzzoo", "is not a valid Dockerfile"},
		"compose":    {"compose", "a: [", "is not a valid Docker Compose file"},
		"kubernetes": {"kubernetes", "kind: [", "is not a valid Kubernetes manifest"},
	} {
		rec := b.do(multipartScan(t, "/v1/scans", map[string]string{"type": tt.typ, "content": tt.content}, "", nil))
		var body struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&body)
		msg := body.Error.Message
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(msg, tt.want) ||
			strings.Contains(msg, "--type") || strings.Contains(msg, "yaml:") || strings.Contains(msg, "syntax error") {
			t.Errorf("%s: got %d %q", name, rec.Code, msg)
		}
	}
}

// Everything an attacker controls is shown as text: file content, the upload's file name,
// pasted text echoed into the form, and the Google profile name.
func TestHostileInputIsInert(t *testing.T) {
	const (
		img    = `<img src=x onerror=alert(1)>`
		script = `<script>alert(1)</script>`
		rlo    = "\u202e" // right-to-left override: "evil\u202elmy.exe" displays as "evilexe.yml"
	)
	b := signedIn(t, slog.New(slog.DiscardHandler))
	file := []byte("FROM alpine\nLABEL a=\"" + script + "\"\nENV B=" + rlo + "x\n")
	assertInert := func(name, body string, bad ...string) {
		t.Helper()
		for _, bad := range append(bad, "<script>", "<img", "</textarea><") {
			if strings.Contains(body, bad) {
				t.Errorf("%s: %q reached the page unescaped", name, bad)
			}
		}
	}

	res := b.do(multipartScan(t, "/scan", nil, `"`+img+rlo+`.Dockerfile`, file))
	if res.Code != http.StatusOK {
		t.Fatalf("upload: got %d", res.Code)
	}
	assertInert("upload result", res.Body.String(), rlo)
	if !strings.Contains(res.Body.String(), "&lt;img") {
		t.Error("file name not shown as text")
	}

	echo := b.do(multipartScan(t, "/scan", map[string]string{"content": "</textarea>" + script}, "", nil))
	if echo.Code != http.StatusUnprocessableEntity {
		t.Fatalf("paste: got %d", echo.Code)
	}
	assertInert("form echo", echo.Body.String(), rlo)

	api := b.do(multipartScan(t, "/v1/scans", nil, img+rlo+".Dockerfile", file))
	assertInert("API JSON", api.Body.String()) // JSON escapes <, > and & as \u003c...
	var rep report.Report
	_ = json.Unmarshal(api.Body.Bytes(), &rep)
	if strings.Contains(rep.TargetFile, rlo) {
		t.Error("format characters kept in the file name")
	}

	_, cb := signIn(t, func(c map[string]any) { c["name"] = img + script })
	if cb.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: got %d", cb.Code)
	}
	evil, _ := signIn(t, func(c map[string]any) { c["name"] = img + script; c["email"] = `"` + img })
	assertInert("profile name", evil.get("/").Body.String(), rlo)
}

// F1: line count, not only bytes, bounds the memory a result page needs.
// F2: imported Dockerfile rules are quadratic in instructions, so their count is bounded too.
func TestScanComplexityCaps(t *testing.T) {
	lines := func(n int) string { return "FROM a\n" + strings.Repeat("# c\n", n-1) }
	runs := func(n int) string { return "FROM a\n" + strings.Repeat("RUN a\n", n-1) }
	for name, tt := range map[string]struct {
		content string
		want    int
		code    string
	}{
		"at line cap":          {lines(maxLines), http.StatusOK, ""},
		"over line cap":        {lines(maxLines + 1), http.StatusUnprocessableEntity, "too_many_lines"},
		"blank-line flood":     {"FROM a" + strings.Repeat("\n", maxFileSize-10), http.StatusUnprocessableEntity, "too_many_lines"},
		"over instruction cap": {runs(maxInstructions + 1), http.StatusUnprocessableEntity, "too_complex"},
	} {
		b := signedIn(t, slog.New(slog.DiscardHandler))
		start := time.Now()
		rec := b.do(multipartScan(t, "/v1/scans", map[string]string{"type": "dockerfile", "content": tt.content}, "", nil))
		var body struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&body)
		if rec.Code != tt.want || body.Error.Code != tt.code {
			t.Errorf("%s: got %d %q, want %d %q", name, rec.Code, body.Error.Code, tt.want, tt.code)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// F1: the API does not build the page's line view.
func TestAPIDoesNotBuildLines(t *testing.T) {
	s := newScanner(newTestRules(t), slog.New(slog.DiscardHandler))
	release, _ := s.acquire("u")
	res, err := s.run(t.Context(), "u", scanInput{Name: "Dockerfile", Data: []byte(dockerfile)}, release)
	if err != nil || res.Lines != nil {
		t.Errorf("got %v lines, %v", len(res.Lines), err)
	}
}

// F3: a panic while scanning is an internal error, not a crashed process, and frees its slot.
func TestScanPanicRecovered(t *testing.T) {
	s := newScanner(newTestRules(t), slog.New(slog.DiscardHandler))
	s.scanFn = func(context.Context, scanInput) outcome { panic("parser bug") }
	release, _ := s.acquire("u")
	if _, err := s.run(t.Context(), "u", scanInput{Name: "Dockerfile", Data: []byte(dockerfile)}, release); err == nil {
		t.Fatal("no error")
	}
	if len(s.slots) != 0 {
		t.Error("slot not freed")
	}
}

// F4: long names are cut at a character boundary.
func TestCleanNameKeepsUTF8(t *testing.T) {
	name := cleanName(strings.Repeat("a", 254)+"é.Dockerfile", "x")
	if !utf8.ValidString(name) || len(name) > 255 {
		t.Errorf("got %d bytes, valid %v", len(name), utf8.ValidString(name))
	}
}
