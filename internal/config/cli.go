package config

// The variables of the operator commands (`signalgate admin`, the
// `keys retire` guard, `send`, `healthcheck`, `doctor` and `demo`), beside the admin token's
// (EnvAdminToken, EnvAdminTokenFile) and the credentials file's
// (EnvCredentialsFile, bootstrap.go).
const (
	// EnvAdminURL is the admin plane the CLI talks to (flag --admin-url).
	EnvAdminURL = "SIGNALGATE_ADMIN_URL"
	// EnvURL is the data plane `send` posts to (flag --url).
	EnvURL = "SIGNALGATE_URL"
	// EnvAPIKey is the sgk_ API key `send` sends when no flag gives one;
	// EnvAPIKeyFile names a file holding it instead.
	EnvAPIKey     = "SIGNALGATE_API_KEY"
	EnvAPIKeyFile = EnvAPIKey + "_FILE"
	// EnvWorkerOpsURL is the worker's ops listener `doctor` reads the
	// worker's metrics and health from (flag --worker-ops-url).
	EnvWorkerOpsURL = "SIGNALGATE_WORKER_OPS_URL"
	// EnvCLICommand is the command a hint of `admin`, `keys` or `demo`
	// prints before an admin command, such as the go-live line that ends
	// `flows apply`.
	EnvCLICommand = "SIGNALGATE_CLI_COMMAND"
)

// Defaults of the CLI targets: right for a binary on the host that runs
// serve (and the worker). Inside a container 127.0.0.1 is the container
// itself, so compose sets the variables to the services' names.
const (
	DefaultAdminURL     = "http://127.0.0.1:8081"
	DefaultURL          = "http://127.0.0.1:8080"
	DefaultWorkerOpsURL = "http://127.0.0.1:9090"
)

// DefaultCLICommand is the admin command of a binary on the host. Compose
// sets SIGNALGATE_CLI_COMMAND to "docker compose run --rm cli" for the
// services that print hints, so a hint names the form the user runs.
const DefaultCLICommand = "signalgate admin"

// CLI is the configuration of the operator commands. Flags override every
// field.
type CLI struct {
	// AdminURL is SIGNALGATE_ADMIN_URL, else DefaultAdminURL.
	AdminURL string
	// URL is SIGNALGATE_URL, else DefaultURL.
	URL string
	// WorkerOpsURL is SIGNALGATE_WORKER_OPS_URL, else DefaultWorkerOpsURL.
	WorkerOpsURL string
	// Addr is SIGNALGATE_ADDR as set ("" when unset): `healthcheck` probes
	// the data listener a serve in the same environment listens on.
	Addr string
	// OpsAddr is OPS_ADDR as set ("" when unset): `healthcheck worker`
	// probes the ops listener a worker in the same environment listens on.
	OpsAddr string
	// CredentialsFile is SIGNALGATE_CREDENTIALS_FILE, else
	// DefaultCredentialsFile: the file `admin credentials show` prints and
	// `admin credentials forget` deletes.
	CredentialsFile string
	// Command is SIGNALGATE_CLI_COMMAND, else DefaultCLICommand: what a
	// hint prints before an admin command.
	Command string
}

// LoadCLI reads the CLI section. It never fails: the commands check the
// URLs they use.
func LoadCLI() CLI {
	return CLI{
		AdminURL: getenv(EnvAdminURL, DefaultAdminURL),
		URL:      getenv(EnvURL, DefaultURL),

		WorkerOpsURL: getenv(EnvWorkerOpsURL, DefaultWorkerOpsURL),
		Addr:         readEnv("SIGNALGATE_ADDR"),
		OpsAddr:      readEnv("OPS_ADDR"),

		CredentialsFile: getenv(EnvCredentialsFile, DefaultCredentialsFile),
		Command:         getenv(EnvCLICommand, DefaultCLICommand),
	}
}

// LoadAdminToken reads the admin token the CLI sends:
// SIGNALGATE_ADMIN_TOKEN, or the content of the file
// SIGNALGATE_ADMIN_TOKEN_FILE without its trailing line break; "" when
// neither is set. from names where the value came from, for the caller's
// refusal of a malformed value: "SIGNALGATE_ADMIN_TOKEN", or
// "SIGNALGATE_ADMIN_TOKEN_FILE (<path>)"; "" when unset. Both set, or a
// file that cannot be read, is an error that holds no value. The caller
// checks the token's format and checksum.
func LoadAdminToken() (token, from string, err error) {
	return secretFrom(EnvAdminToken, "")
}

// LoadAPIKey reads the API key `signalgate send` sends when no flag gives
// one: SIGNALGATE_API_KEY, or the content of the file SIGNALGATE_API_KEY_FILE
// without its trailing line break; "" when neither is set. from is as for
// LoadAdminToken; the caller checks the key offline.
func LoadAPIKey() (key, from string, err error) {
	return secretFrom(EnvAPIKey, "")
}
