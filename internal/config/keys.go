package config

// EnvRSAKeysDir names the RSA keyring directory: one <kid hex>.pem file per
// key (RSA-2048, PKCS#8), read by `signalgate keys` and, once the data
// plane opens sgo1 envelopes, by `signalgate serve` at start and on SIGHUP.
const EnvRSAKeysDir = "SIGNALGATE_RSA_KEYS_DIR"

// Keys is the configuration of `signalgate keys`.
type Keys struct {
	// RSAKeysDir is SIGNALGATE_RSA_KEYS_DIR, empty when unset (there is
	// no default directory; the --dir flag overrides it).
	RSAKeysDir string
}

// LoadKeys reads the keyring section. It never fails: an unset directory
// is the caller's usage error.
func LoadKeys() Keys {
	return Keys{RSAKeysDir: readEnv(EnvRSAKeysDir)}
}
