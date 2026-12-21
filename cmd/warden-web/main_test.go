package main

import (
	"os"
	"path/filepath"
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
