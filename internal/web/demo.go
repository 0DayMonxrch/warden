package web

import (
	"context"
	"embed"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/rules"
	"github.com/0DayMonxrch/warden/pkg/scan"
	"github.com/0DayMonxrch/warden/pkg/trivy"
)

// samplesFS holds copies of files in testdata/samples (go:embed cannot reach that folder);
// TestDemoSamplesMatchTestdata keeps them equal.
//
//go:embed samples
var samplesFS embed.FS

// sample is one demo file. Visitors choose it by ID from this fixed list, never by path.
type sample struct {
	ID, Kind, Title, File, About string
}

var demoSamples = []sample{
	{"dockerfile-python", "Dockerfile", "Python service", "Dockerfile.python-careless",
		"A typical service image: it runs as root and pipes a script from the internet into a shell."},
	{"compose-web-stack", "Compose", "Web stack", "compose.web-stack.yml",
		"A web app with a database and a monitoring agent that mounts the Docker socket."},
	{"k8s-node-agent", "Kubernetes", "Node agent", "k8s.node-agent.yml",
		"A DaemonSet with host access: privileged containers and host paths give a way out to the node."},
	{"k8s-secure-web", "Kubernetes", "Hardened Deployment", "k8s.secure-web.yml",
		"A Deployment that follows the rules, to show what a clean report looks like."},
}

// scanTimeout bounds one scan (L1).
const scanTimeout = 20 * time.Second

type line struct {
	N       int
	Text    string
	Flagged bool // a finding points at this line
	Note    bool // a "# want:" annotation the CLI tests read
}

// excerpt is the landing page's hero: a few lines of a sample around its worst finding.
type excerpt struct {
	Sample  *demoSample
	Lines   []line
	Finding rules.Finding
}

type demoSample struct {
	sample
	Lines  []line
	Report *report.Report
}

// demo holds the samples and their reports, computed once at startup and only read afterwards,
// so the demo costs no scan per request and stays up under load.
type demo struct {
	order []*demoSample
	byID  map[string]*demoSample
	hero  *excerpt
}

type indexPage struct {
	Hero    *excerpt
	Samples []*demoSample
}

type demoPage struct {
	Samples []*demoSample
	Current *demoSample
}

func newDemo(engine *trivy.Engine) (*demo, error) {
	d := &demo{byID: map[string]*demoSample{}}
	for _, s := range demoSamples {
		data, err := samplesFS.ReadFile("samples/" + s.File)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		rep, err := scanSample(ctx, s.File, data, engine)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("demo sample %s: %w", s.ID, err)
		}
		ds := &demoSample{sample: s, Report: rep}
		flagged := map[int]bool{}
		for _, f := range rep.Findings {
			flagged[f.Line] = true
		}
		for i, text := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			ds.Lines = append(ds.Lines, line{N: i + 1, Text: text, Flagged: flagged[i+1],
				Note: strings.HasPrefix(text, "# want")})
		}
		d.order = append(d.order, ds)
		d.byID[s.ID] = ds
	}
	d.hero = newExcerpt(d.order[0])
	return d, nil
}

// newExcerpt picks the most severe finding that has a line, with up to two lines either side.
func newExcerpt(s *demoSample) *excerpt {
	var best *rules.Finding
	for i, f := range s.Report.Findings {
		if f.Line > 0 && (best == nil || f.Severity.Level() > best.Severity.Level()) {
			best = &s.Report.Findings[i]
		}
	}
	if best == nil {
		return nil
	}
	from, to := max(best.Line-3, 0), min(best.Line+2, len(s.Lines))
	e := &excerpt{Sample: s, Finding: *best}
	for _, l := range s.Lines[from:to] {
		if !l.Note { // test annotations mean nothing to a visitor
			e.Lines = append(e.Lines, l)
		}
	}
	return e
}

func (d *demo) index(p *pages) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.render(w, r, "index.html", indexPage{Hero: d.hero, Samples: d.order})
	}
}

func scanSample(ctx context.Context, name string, data []byte, engine *trivy.Engine) (*report.Report, error) {
	sc, err := scan.Parse(name, data, "auto")
	if err != nil {
		return nil, err
	}
	return scan.Run(ctx, sc, engine)
}

// handler serves /demo (the first sample, so a report is one click from the first page) and
// /demo/{sample}.
func (d *demo) handler(p *pages) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cur := d.order[0]
		if id := r.PathValue("sample"); id != "" {
			var ok bool
			if cur, ok = d.byID[id]; !ok {
				http.NotFound(w, r)
				return
			}
		}
		p.render(w, r, "demo.html", demoPage{Samples: d.order, Current: cur})
	}
}
