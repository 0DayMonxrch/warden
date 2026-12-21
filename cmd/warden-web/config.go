package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/0DayMonxrch/warden/internal/web"
)

// Parameter names under the prefix. All are SecureString parameters; keys are base64.
const (
	paramOriginSecret = "origin-secret"
	paramSessionKey   = "session-key"
	paramUserIDKey    = "user-id-key"
	paramGoogleSecret = "google-client-secret"
	defaultPrefix     = "/warden/"
)

// paramStore reads decrypted parameters. Missing names are absent from the result.
type paramStore interface {
	GetParameters(ctx context.Context, names []string) (map[string]string, error)
}

// prodConfig builds the production configuration: settings that are not secret come from the
// Lambda environment, secrets from Parameter Store, read once at startup (WS9). Errors name
// what is wrong, never a value, because main logs them.
func prodConfig(ctx context.Context, getenv func(string) string, store paramStore) (web.Config, error) {
	cfg := web.Config{PublicURL: getenv("WARDEN_PUBLIC_URL")}
	clientID := getenv("WARDEN_GOOGLE_CLIENT_ID")
	if cfg.PublicURL == "" || clientID == "" {
		return cfg, errors.New("WARDEN_PUBLIC_URL and WARDEN_GOOGLE_CLIENT_ID must be set")
	}
	prefix := getenv("WARDEN_PARAMETER_PREFIX")
	if prefix == "" {
		prefix = defaultPrefix
	}

	names := []string{prefix + paramOriginSecret, prefix + paramSessionKey, prefix + paramUserIDKey, prefix + paramGoogleSecret}
	values, err := store.GetParameters(ctx, names)
	if err != nil {
		return cfg, fmt.Errorf("read parameters: %w", err)
	}
	var missing []string
	for _, n := range names {
		if values[n] == "" {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return cfg, fmt.Errorf("missing parameters: %s", strings.Join(missing, ", "))
	}

	cfg.OriginSecret = values[prefix+paramOriginSecret]
	if cfg.SessionKey, err = decodeKey(prefix+paramSessionKey, values[prefix+paramSessionKey]); err != nil {
		return cfg, err
	}
	if cfg.UserIDKey, err = decodeKey(prefix+paramUserIDKey, values[prefix+paramUserIDKey]); err != nil {
		return cfg, err
	}
	cfg.Google = &web.GoogleConfig{ClientID: clientID, ClientSecret: values[prefix+paramGoogleSecret]}
	return cfg, nil // web.New checks lengths and the rest
}

func decodeKey(name, value string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("%s is not base64; create it with: openssl rand -base64 32", name)
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("%s decodes to %d bytes; it needs 32", name, len(key))
	}
	return key, nil
}

// ssmStore reads parameters with the Lambda role's credentials.
type ssmStore struct{ client *ssm.Client }

func newSSMStore(ctx context.Context) (*ssmStore, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx) // region and credentials from the Lambda environment
	if err != nil {
		return nil, err
	}
	return &ssmStore{client: ssm.NewFromConfig(awsCfg)}, nil
}

func (s *ssmStore) GetParameters(ctx context.Context, names []string) (map[string]string, error) {
	out, err := s.client.GetParameters(ctx, &ssm.GetParametersInput{Names: names, WithDecryption: aws.Bool(true)})
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, p := range out.Parameters {
		values[aws.ToString(p.Name)] = aws.ToString(p.Value)
	}
	return values, nil // names in out.InvalidParameters are absent; prodConfig reports them
}
