package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The dev Google client file holds a secret: refuse it if other users can read it.
func TestReadGoogleClient(t *testing.T) {
	const valid = `{"web":{"client_id":"id.apps.googleusercontent.com","client_secret":"s3cret"}}`
	for name, tt := range map[string]struct {
		data string
		mode os.FileMode
		ok   bool
	}{
		"valid":          {valid, 0o600, true},
		"group readable": {valid, 0o640, false},
		"world readable": {valid, 0o644, false},
		"no secret":      {`{"web":{"client_id":"id"}}`, 0o600, false},
		"desktop client": {`{"installed":{"client_id":"id","client_secret":"s"}}`, 0o600, false},
		"not JSON":       {"client_id=id", 0o600, false},
	} {
		path := filepath.Join(t.TempDir(), "client_secret.json")
		if err := os.WriteFile(path, []byte(tt.data), tt.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tt.mode); err != nil { // umask may have narrowed it
			t.Fatal(err)
		}
		g, err := readGoogleClient(path)
		if (err == nil) != tt.ok {
			t.Errorf("%s: err %v", name, err)
		}
		if tt.ok && (g.ClientID == "" || g.ClientSecret != "s3cret") {
			t.Errorf("%s: got %+v", name, g)
		}
	}
}

type fakeStore map[string]string

func (f fakeStore) GetParameters(_ context.Context, names []string) (map[string]string, error) {
	out := map[string]string{}
	for _, n := range names {
		if v, ok := f[n]; ok {
			out[n] = v
		}
	}
	return out, nil
}

// Production reads non-secret settings from the environment and secrets from Parameter Store,
// and refuses to start on anything missing or malformed. Errors never contain a secret value.
func TestProdConfig(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	env := map[string]string{
		"WARDEN_PUBLIC_URL":       "https://warden.example",
		"WARDEN_GOOGLE_CLIENT_ID": "id.apps.googleusercontent.com",
	}
	secrets := fakeStore{
		"/warden/origin-secret":        strings.Repeat("o", 64),
		"/warden/session-key":          key,
		"/warden/user-id-key":          key,
		"/warden/google-client-secret": "GOCSPX-test-secret",
	}
	getenv := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	cfg, err := prodConfig(t.Context(), getenv(env), secrets)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Dev || cfg.PublicURL != env["WARDEN_PUBLIC_URL"] || len(cfg.SessionKey) != 32 ||
		cfg.Google.ClientSecret != "GOCSPX-test-secret" || cfg.OriginSecret != secrets["/warden/origin-secret"] {
		t.Errorf("got %+v", cfg)
	}

	without := func(m map[string]string, k string) map[string]string {
		out := map[string]string{}
		for kk, v := range m {
			if kk != k {
				out[kk] = v
			}
		}
		return out
	}
	for name, tt := range map[string]struct {
		env     map[string]string
		secrets fakeStore
	}{
		"no public URL":     {without(env, "WARDEN_PUBLIC_URL"), secrets},
		"no client ID":      {without(env, "WARDEN_GOOGLE_CLIENT_ID"), secrets},
		"missing parameter": {env, fakeStore(without(secrets, "/warden/session-key"))},
		"key not base64":    {env, fakeStore(merge(secrets, "/warden/session-key", "not base64!"))},
		"key too short":     {env, fakeStore(merge(secrets, "/warden/user-id-key", base64.StdEncoding.EncodeToString([]byte("short"))))},
	} {
		_, err := prodConfig(t.Context(), getenv(tt.env), tt.secrets)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, v := range tt.secrets {
			if len(v) > 4 && strings.Contains(err.Error(), v) {
				t.Errorf("%s: error contains a secret value: %v", name, err)
			}
		}
	}
}

func merge(m map[string]string, k, v string) map[string]string {
	out := map[string]string{k: v}
	for kk, vv := range m {
		if kk != k {
			out[kk] = vv
		}
	}
	return out
}
