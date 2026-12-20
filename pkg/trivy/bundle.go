package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Limits on a downloaded bundle. The published one is about 0.25 MB compressed.
const (
	maxBundleSize   = 16 << 20
	maxUnpackedSize = 64 << 20
)

var ruleID = regexp.MustCompile(`(?m)^#\s+id:\s*"?([\w-]+)`)

// wanted reports whether a file holds a rule Warden runs or a library for one. The other
// rules need Trivy functions this package does not provide, or cluster data.
func wanted(name string, src []byte) bool {
	switch name = "/" + name; {
	case strings.Contains(name, "/policies/docker/"), strings.Contains(name, "/policies/kubernetes/lib/"):
		return true
	case strings.Contains(name, "/policies/kubernetes/"):
		id := ruleID.FindSubmatch(src)
		return id != nil && kubernetesRules[string(id[1])]
	}
	return false
}

// readBundle returns the rules Warden runs and their libraries by path.
// Nothing is written to disk, so entry names cannot escape a directory.
func readBundle(data []byte) (map[string]string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{R: gz, N: maxUnpackedSize}
	archive := tar.NewReader(limited)
	modules := make(map[string]string)
	for {
		hdr, err := archive.Next()
		if errors.Is(err, io.EOF) && limited.N > 0 {
			return modules, nil
		}
		if err != nil {
			return nil, fmt.Errorf("unpack (limit %d bytes): %w", maxUnpackedSize, err)
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(hdr.Name, ".rego") ||
			strings.HasSuffix(hdr.Name, "_test.rego") {
			continue
		}
		src, err := io.ReadAll(archive)
		if err != nil {
			return nil, fmt.Errorf("unpack %s: %w", hdr.Name, err)
		}
		if wanted(hdr.Name, src) {
			modules[hdr.Name] = string(src)
		}
	}
}
