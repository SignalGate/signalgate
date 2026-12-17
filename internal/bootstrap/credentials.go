package bootstrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/SignalGate/signalgate/internal/cli/redact"
)

// Credentials is the record bootstrap init writes to
// SIGNALGATE_CREDENTIALS_FILE: what an operator copies into a backend and
// a page. Its URLs are values to copy; no command uses them as its own
// target.
type Credentials struct {
	// BaseURL is the data plane as browsers and backends reach it
	// (SIGNALGATE_PUBLIC_URL).
	BaseURL string `json:"base_url"`
	// AdminURL is the admin plane as the operator reaches it
	// (SIGNALGATE_PUBLIC_ADMIN_URL).
	AdminURL string `json:"admin_url"`
	// TenantID is the tenant init created.
	TenantID string `json:"tenant_id"`
	// APIKey is that tenant's sgk_ key, the one copy of it besides the
	// backend's: the database stores only its hash.
	APIKey string `json:"api_key"`
	// CollectorConfig is the tenant's public sgc1_ collector config for the
	// keyring's newest key.
	CollectorConfig string `json:"collector_config"`
}

// Marshal returns the file's bytes: the record as indented JSON with a
// final line break.
func (c Credentials) Marshal() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// ErrNoCredentials is ReadCredentials' answer when the file does not
// exist (it wraps fs.ErrNotExist).
var ErrNoCredentials = errors.New("no credentials file")

// ReadCredentials reads the credentials file at path: exactly one JSON
// object with the five members of Credentials, each a string (null is
// not one), and nothing else. A missing file is ErrNoCredentials. No error
// holds the file's content, and none prints a path that may be a secret
// (a key or a URL set as SIGNALGATE_CREDENTIALS_FILE): it prints as
// <redacted> (redact.Plain and redact.Error).
func ReadCredentials(path string) (*Credentials, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w at %s: %w", ErrNoCredentials, redact.Plain(path), redact.Error(err))
	}
	if err != nil {
		return nil, redact.Error(err)
	}
	shown := redact.Plain(path)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%s is not a credentials file: not a JSON object", shown)
	}
	for _, k := range []string{"base_url", "admin_url", "tenant_id", "api_key", "collector_config"} {
		v, ok := raw[k]
		if !ok {
			return nil, fmt.Errorf("%s is not a credentials file: it has no %s", shown, k)
		}
		// json decodes null into a string as nothing at all, without an
		// error: a member must be a JSON string itself.
		if v = bytes.TrimSpace(v); len(v) == 0 || v[0] != '"' {
			return nil, fmt.Errorf("%s is not a credentials file: %s is not a string", shown, k)
		}
	}
	var c Credentials
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s is not a credentials file: %s", shown, jsonFault(err))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s is not a credentials file: data after the JSON object", shown)
	}
	return &c, nil
}

// jsonFault describes a decode error without quoting the input.
func jsonFault(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("%s is not a string", typeErr.Field)
	}
	if msg := err.Error(); len(msg) > 0 && bytes.HasPrefix([]byte(msg), []byte("json: unknown field ")) {
		return "an unknown member " + msg[len("json: unknown field "):]
	}
	return "malformed JSON"
}
