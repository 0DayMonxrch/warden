package trivy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

const (
	registryURL    = "https://ghcr.io"
	repository     = "aquasecurity/trivy-checks"
	layerMediaType = "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip"

	// DefaultRef follows compatible releases. Trivy moves to a new major tag when rules
	// need functions older versions do not have.
	DefaultRef = "2"

	maxManifestSize = 1 << 20
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	tagPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// Client downloads rule bundles from an OCI registry.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient returns a client for the registry Trivy publishes to.
func NewClient() *Client {
	return &Client{BaseURL: registryURL, HTTP: &http.Client{Timeout: 2 * time.Minute}}
}

// fetch downloads the bundle for ref, a tag or a manifest digest.
//
// The bundle is checked against the digest in its manifest. With a tag, the manifest is
// trusted on the strength of TLS to the registry; with a digest, it is checked as well.
func (c *Client) fetch(ctx context.Context, ref string) ([]byte, Source, error) {
	if !tagPattern.MatchString(ref) && !digestPattern.MatchString(ref) {
		return nil, Source{}, fmt.Errorf("invalid ref %q: want a tag or sha256 digest", ref)
	}

	// The registry requires a token even for anonymous pulls.
	var auth struct{ Token string }
	body, err := c.get(ctx, "/token?scope="+url.QueryEscape("repository:"+repository+":pull"), "", "", maxManifestSize)
	if err != nil {
		return nil, Source{}, err
	}
	if err := json.Unmarshal(body, &auth); err != nil {
		return nil, Source{}, fmt.Errorf("decode registry token: %w", err)
	}

	body, err = c.get(ctx, "/v2/"+repository+"/manifests/"+ref, auth.Token, "application/vnd.oci.image.manifest.v1+json", maxManifestSize)
	if err != nil {
		return nil, Source{}, err
	}
	src := Source{Manifest: sha256Digest(body)}
	if digestPattern.MatchString(ref) && src.Manifest != ref {
		return nil, Source{}, fmt.Errorf("manifest digest is %s, want %s", src.Manifest, ref)
	}
	var manifest struct {
		Layers []struct {
			MediaType string
			Digest    string
		}
		Annotations map[string]string
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, Source{}, fmt.Errorf("decode manifest: %w", err)
	}
	if len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != layerMediaType {
		return nil, Source{}, fmt.Errorf("manifest for %q is not a rule bundle", ref)
	}
	src.Digest = manifest.Layers[0].Digest
	src.Version = manifest.Annotations["org.opencontainers.image.version"]
	if !digestPattern.MatchString(src.Digest) || !tagPattern.MatchString(src.Version) {
		return nil, Source{}, fmt.Errorf("manifest has invalid digest %q or version %q", src.Digest, src.Version)
	}

	bundle, err := c.get(ctx, "/v2/"+repository+"/blobs/"+src.Digest, auth.Token, "", maxBundleSize)
	if err != nil {
		return nil, Source{}, err
	}
	if got := sha256Digest(bundle); got != src.Digest {
		return nil, Source{}, fmt.Errorf("bundle digest is %s, manifest says %s", got, src.Digest)
	}
	return bundle, src, nil
}

func (c *Client) get(ctx context.Context, path, token, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token) // dropped by net/http on cross-host redirects
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned %s for %s", resp.Status, path)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download %s: larger than %d bytes", path, limit)
	}
	return data, nil
}

func sha256Digest(b []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}
