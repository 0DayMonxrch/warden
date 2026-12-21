package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
)

//go:embed templates
var templateFS embed.FS

// pages holds one template set per page: the base layout, the partials in templates/partials/
// and that page's blocks. A new page is a new file in templates/. The map is filled by
// newPages and only read afterwards.
type pages struct {
	sets map[string]*template.Template
	log  *slog.Logger
}

func newPages(fsys fs.FS, a *assets, log *slog.Logger) (*pages, error) {
	base, err := template.New("base.html").Funcs(template.FuncMap{
		"asset":      a.path,
		"repoURL":    func() string { return RepoURL },
		"ruleSource": ruleSource,
		"visible":    visible,
		"sentence": func(v any) string { // "HIGH" -> "High": no all-caps labels
			s := strings.ToLower(fmt.Sprint(v))
			if s == "" {
				return s
			}
			return strings.ToUpper(s[:1]) + s[1:]
		},
	}).ParseFS(fsys, "templates/base.html", "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	files, err := fs.Glob(fsys, "templates/*.html")
	if err != nil {
		return nil, err
	}
	p := &pages{sets: map[string]*template.Template{}, log: log}
	for _, f := range files {
		name := path.Base(f)
		if name == "base.html" {
			continue
		}
		set, err := template.Must(base.Clone()).ParseFS(fsys, f)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		p.sets[name] = set
	}
	return p, nil
}

// view is what every template gets: the signed-in user, if any, and the page's own data.
type view struct {
	User *session
	Data any
}

// render writes the page only once it has rendered in full, so an error never sends half a page.
func (p *pages) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	p.renderStatus(w, r, http.StatusOK, name, data)
}

func (p *pages) renderStatus(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	var buf bytes.Buffer
	set, ok := p.sets[name]
	if !ok {
		p.log.Error("unknown page", "page", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := set.ExecuteTemplate(&buf, "base.html", view{User: userFrom(r.Context()), Data: data}); err != nil {
		p.log.Error("render failed", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

type errorPage struct {
	Status         int
	Title, Message string
	SignIn         bool
}

// error shows a page for a browser. API routes use writeError instead.
func (p *pages) error(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	p.renderStatus(w, r, status, "error.html", errorPage{Status: status, Title: title, Message: msg})
}

// requireUser guards pages: a signed-out visitor gets a page that offers sign-in.
func (p *pages) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()) == nil {
			p.renderStatus(w, r, http.StatusUnauthorized, "error.html", errorPage{
				Status: http.StatusUnauthorized, Title: "Sign in to scan your files",
				Message: "Scanning your own files needs a Google account. The samples need none.", SignIn: true})
			return
		}
		next(w, r)
	}
}

func (p *pages) notFound(w http.ResponseWriter, r *http.Request) {
	p.error(w, r, http.StatusNotFound, "Page not found", "This address does not exist on Warden.")
}

// ruleSource names where a rule comes from, for people: Warden's own rules have IDs RULE-nnn,
// all others are imported from Trivy's trivy-checks.
func ruleSource(id string) string {
	if strings.HasPrefix(id, "RULE-") {
		return "Warden rule"
	}
	return "Trivy rule"
}

// bidiControls reorder how text displays without changing what it is ("Trojan Source",
// CVE-2021-42574): a line can look harmless and be something else.
var bidiControls = strings.NewReplacer(
	"\u061c", "⟨U+061C⟩", "\u200e", "⟨U+200E⟩", "\u200f", "⟨U+200F⟩",
	"\u202a", "⟨U+202A⟩", "\u202b", "⟨U+202B⟩", "\u202c", "⟨U+202C⟩", "\u202d", "⟨U+202D⟩", "\u202e", "⟨U+202E⟩",
	"\u2066", "⟨U+2066⟩", "\u2067", "⟨U+2067⟩", "\u2068", "⟨U+2068⟩", "\u2069", "⟨U+2069⟩",
)

// visible shows bidirectional control characters in scanned text as visible markers, so the
// page shows what the file contains. html/template still escapes the result.
func visible(s string) string { return bidiControls.Replace(s) }
