package trivy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits on a downloaded bundle. The published one is about 0.25 MB compressed.
const (
	maxBundleSize   = 16 << 20
	maxUnpackedSize = 64 << 20
)

// readBundle returns the Dockerfile rules and their libraries by path. Rules for other
// targets are left out because they need Trivy functions this package does not provide.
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
			strings.HasSuffix(hdr.Name, "_test.rego") || !strings.Contains("/"+hdr.Name, "/policies/docker/") {
			continue
		}
		src, err := io.ReadAll(archive)
		if err != nil {
			return nil, fmt.Errorf("unpack %s: %w", hdr.Name, err)
		}
		modules[hdr.Name] = string(src)
	}
}
