package web

import (
	"context"
	"embed"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/0DayMonxrch/warden/pkg/report"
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
	ID, Title, File, About string
}

var demoSamples = []sample{
	{"dockerfile-python", "Python service Dockerfile", "Dockerfile.python-careless",
		"A typical service image: it runs as root and pipes a script from the internet into a shell."},
	{"compose-web-stack", "Web stack Compose file", "compose.web-stack.yml",
		"A web app with a database and a monitoring agent that mounts the Docker socket."},
	{"k8s-node-agent", "Kubernetes node agent", "k8s.node-agent.yml",
		"A DaemonSet with host access: privileged containers and host paths give a way out to the node."},
	{"k8s-secure-web", "Hardened Kubernetes Deployment", "k8s.secure-web.yml",
		"A Deployment that follows the rules, to show what a clean report looks like."},
}

// scanTimeout bounds one scan (L1).
const scanTimeout = 20 * time.Second

type line struct {
	N    int
	Text string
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
		for i, text := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			ds.Lines = append(ds.Lines, line{N: i + 1, Text: text})
		}
		d.order = append(d.order, ds)
		d.byID[s.ID] = ds
	}
	return d, nil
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
		p.render(w, "demo.html", demoPage{Samples: d.order, Current: cur})
	}
}
