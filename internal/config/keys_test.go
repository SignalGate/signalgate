package config

import "testing"

// TestLoadKeys: SIGNALGATE_RSA_KEYS_DIR is read as it is, with no default.
func TestLoadKeys(t *testing.T) {
	t.Setenv(EnvRSAKeysDir, "")
	if got := LoadKeys(); got.RSAKeysDir != "" {
		t.Errorf("unset: %q, want empty", got.RSAKeysDir)
	}
	t.Setenv(EnvRSAKeysDir, "/var/lib/signalgate/keys")
	if got := LoadKeys(); got.RSAKeysDir != "/var/lib/signalgate/keys" {
		t.Errorf("set: %q", got.RSAKeysDir)
	}
	if EnvRSAKeysDir != "SIGNALGATE_RSA_KEYS_DIR" {
		t.Errorf("EnvRSAKeysDir = %s", EnvRSAKeysDir)
	}
}
