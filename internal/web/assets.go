package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
)

// contentTypes lists every asset type served. A fixed list, because the Lambda base image has
// no system MIME table, and an unlisted type fails startup instead of being served untyped.
var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".woff2": "font/woff2",
}

//go:embed static
var staticFS embed.FS

// assets serves the embedded static files under names that include a hash of their content,
// so browsers can cache them for a year and still fetch a new file after a deploy.
// Both maps are filled by newAssets and only read afterwards.
type assets struct {
	files map[string]asset  // "app.1a2b3c4d5e6f.css" -> file
	paths map[string]string // "app.css" -> "/static/app.1a2b3c4d5e6f.css"
}

type asset struct {
	data        []byte
	contentType string
}

func newAssets(fsys fs.FS) (*assets, error) {
	entries, err := fs.ReadDir(fsys, "static")
	if err != nil {
		return nil, err
	}
	// Stylesheets go last: they refer to the other assets, whose hashed names must be known.
	slices.SortStableFunc(entries, func(x, y fs.DirEntry) int {
		return boolCmp(path.Ext(x.Name()) == ".css", path.Ext(y.Name()) == ".css")
	})
	a := &assets{files: map[string]asset{}, paths: map[string]string{}}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		data, err := fs.ReadFile(fsys, "static/"+name)
		if err != nil {
			return nil, err
		}
		ext := path.Ext(name)
		contentType, ok := contentTypes[ext]
		if !ok {
			return nil, fmt.Errorf("asset %s: unknown content type", name)
		}
		if ext == ".css" {
			for orig, hashed := range a.paths {
				data = bytes.ReplaceAll(data, []byte(`url("`+orig+`")`), []byte(`url("`+hashed+`")`))
			}
		}
		sum := sha256.Sum256(data)
		hashed := strings.TrimSuffix(name, ext) + "." + hex.EncodeToString(sum[:6]) + ext
		a.files[hashed] = asset{data: data, contentType: contentType}
		a.paths[name] = "/static/" + hashed
	}
	return a, nil
}

func boolCmp(x, y bool) int {
	switch {
	case x == y:
		return 0
	case x:
		return 1
	default:
		return -1
	}
}

// path is the template function "asset". An unknown name fails the page instead of linking nothing.
func (a *assets) path(name string) (string, error) {
	p, ok := a.paths[name]
	if !ok {
		return "", fmt.Errorf("unknown asset %q", name)
	}
	return p, nil
}

func (a *assets) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f, ok := a.files[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", f.contentType)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(f.data)
}
