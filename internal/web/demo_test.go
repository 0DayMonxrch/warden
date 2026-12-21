package web

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/rules"
)

// W1: the first page links to /demo, which shows a sample report at once.
func TestDemo(t *testing.T) {
	h := newTestServer(t, Config{Dev: true})
	if !strings.Contains(get(h, "/", "").Body.String(), `href="/demo"`) {
		t.Fatal("first page does not link to the demo")
	}
	first := get(h, "/demo", "")
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), demoSamples[0].Title) {
		t.Fatalf("/demo: got %d", first.Code)
	}
	for _, s := range demoSamples {
		rec := get(h, "/demo/"+s.ID, "")
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, s.Title) {
			t.Errorf("%s: got %d", s.ID, rec.Code)
		}
		if !strings.Contains(first.Body.String(), `href="/demo/`+s.ID+`"`) {
			t.Errorf("%s: not linked from /demo", s.ID)
		}
	}
	if !strings.Contains(get(h, "/demo/dockerfile-python", "").Body.String(), "RULE-002") {
		t.Error("python sample: root user not reported")
	}
}

// Samples are chosen by ID from a fixed list, never read by path.
func TestDemoUnknownSample(t *testing.T) {
	h := newTestServer(t, Config{Dev: true})
	for _, path := range []string{"/demo/nope", "/demo/k8s.node-agent.yml", "/demo/%2e%2e%2fserver.go"} {
		if got := get(h, path, "").Code; got != http.StatusNotFound {
			t.Errorf("%s: got %d", path, got)
		}
	}
}

// The demo shows what the CLI's samples show: the copies must not drift from testdata.
func TestDemoSamplesMatchTestdata(t *testing.T) {
	for _, s := range demoSamples {
		got, err := samplesFS.ReadFile("samples/" + s.File)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "samples", s.File))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from testdata/samples", s.File)
		}
	}
}

// W5: text from a scanned file is shown, never run.
func TestReportEscapesFileContent(t *testing.T) {
	const payload = `<script>alert(1)</script>`
	a, err := newAssets(staticFS)
	if err != nil {
		t.Fatal(err)
	}
	p, err := newPages(templateFS, a, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s := &demoSample{
		sample: sample{ID: "x", Title: "x", File: payload},
		Lines:  []line{{N: 1, Text: "ENV A=" + payload}},
		Report: report.NewReport(payload, rules.TargetDockerfile, []rules.Finding{{
			RuleID: "RULE-X", Severity: rules.SeverityHigh, TargetFile: payload, Line: 1,
			Message: payload, Mitigation: payload, AttackVector: payload,
			Related: []rules.Location{{File: payload, Line: 1, Message: payload}},
		}}),
	}
	rec := httptest.NewRecorder()
	p.render(rec, httptest.NewRequest(http.MethodGet, "/demo", nil), "demo.html", demoPage{Samples: []*demoSample{s}, Current: s})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<script>") ||
		!strings.Contains(rec.Body.String(), "&lt;script&gt;") {
		t.Errorf("got %d: %s", rec.Code, rec.Body.String())
	}
}

// Each finding says plainly where its rule comes from; the ruleset digest is for the CLI and API.
func TestReportShowsRuleSource(t *testing.T) {
	body := get(newTestServer(t, Config{Dev: true}), "/demo/dockerfile-python", "").Body.String()
	if strings.Contains(body, "sha256:") || !strings.Contains(body, "Warden rule") || !strings.Contains(body, "Trivy rule") {
		t.Error("rule source not shown plainly")
	}
}
