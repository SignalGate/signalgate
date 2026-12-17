package bootstrap

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/SignalGate/signalgate/internal/config"
)

// The URLs the banner's snippets use: the data plane from a process on the
// docker host (SIGNALGATE_PUBLIC_URL, whose default HostBaseURL is), and
// from a container on the compose network.
const (
	HostBaseURL      = config.DefaultPublicURL
	ContainerBaseURL = "http://server:8080"
	// ComposeNetwork is the compose network a containerised app joins to
	// reach ContainerBaseURL.
	ComposeNetwork = "signalgate"
)

// banner is the text init prints when it is done.
type banner struct {
	// created: this run initialised the database; otherwise it was
	// initialised already and nothing was written.
	created bool
	tenant  string
	// publicURL is SIGNALGATE_PUBLIC_URL: the base URL of the host-process
	// snippets and the curl smoke, as credentials.json's base_url
	// (HostBaseURL when empty).
	publicURL string

	credentialsFile     string
	credentialsPresent  bool
	credentialsReplaced bool

	// apiKey is printed only when it is set (a terminal, or
	// --show-secrets).
	apiKey string
	// collectorConfig is the new tenant's (a re-run does not know it).
	collectorConfig string
	// scriptTag, or tagWarning when there is none.
	scriptTag, tagWarning string
}

// write prints the banner. Nothing but apiKey is secret, and it is printed
// only when set.
func (b banner) write(w io.Writer) error {
	bw := bufio.NewWriter(w)
	p := func(format string, args ...any) { fmt.Fprintf(bw, format+"\n", args...) }
	host := strings.TrimRight(b.publicURL, "/")
	if host == "" {
		host = HostBaseURL
	}

	if b.created {
		p("SignalGate is initialised: tenant %q with one API key, %q.", b.tenant, InitKeyName)
		p("")
		p("Credentials (base_url, admin_url, tenant_id, api_key, collector_config):")
		p("  %s", b.credentialsFile)
		if b.credentialsReplaced {
			p("  (it replaced a file an earlier database left there)")
		}
		if b.apiKey != "" {
			p("The API key, for your backend's secret store (also in the file):")
			p("  %s", b.apiKey)
		} else {
			p("The API key is not printed here because this output is not a terminal")
			p("(--show-secrets prints it). Show the credentials with")
			p("  docker compose run --rm cli credentials show")
		}
	} else {
		p("SignalGate is already initialised: the database has a tenant, so nothing")
		p("was written (SIGNALGATE_INIT_API_KEY applies to a new database only).")
		p("")
		if b.credentialsPresent {
			p("Credentials: %s. Show them with", b.credentialsFile)
			p("  docker compose run --rm cli credentials show")
		} else {
			p("Credentials: %s is missing: it was forgotten, or this", b.credentialsFile)
			p("database was initialised elsewhere, and init writes it for a new database")
			p("only. Create an API key for your backend with")
			p("  docker compose run --rm cli api-keys create --name <name>")
		}
	}

	p("")
	p("Next steps")
	p("")
	p("1. Install a server client and give it base_url explicitly: %s", host)
	p("   (SIGNALGATE_PUBLIC_URL) from a process on this host, %s from a", ContainerBaseURL)
	p("   container on the docker network %s.", ComposeNetwork)
	p("     pip install signalgate-oss")
	p("       Client(base_url=%q, api_key=api_key)", host)
	p("     npm install @signalgate/oss-node @signalgate/oss-browser")
	p("       new Client({ baseUrl: %q, apiKey })", host)
	p("     go get github.com/SignalGate/signalgate/clients/go")
	p("       signalgate.New(%q, apiKey)", host)
	p("")
	if b.collectorConfig != "" {
		p("2. Collect in the browser with the tenant's collector config (public):")
		p("     %s", b.collectorConfig)
	} else {
		p("2. Collect in the browser with the tenant's collector config (public):")
		p("     docker compose run --rm cli collector-config")
	}
	if b.scriptTag != "" {
		p("   in createCollector({ config }) of @signalgate/oss-browser, or with this tag:")
		p("     %s", b.scriptTag)
	} else {
		p("   in createCollector({ config }) of @signalgate/oss-browser. Note: %s.", strings.TrimSuffix(b.tagWarning, "."))
	}
	p("")
	p("3. Protect a step: three flows that start in shadow mode.")
	p("     docker compose run --rm cli protect --method <m> --target <t>")
	p("")
	p("4. Smoke test (no envelope, so the answer names ENVELOPE_MISSING):")
	if b.apiKey != "" {
		p("     export SIGNALGATE_OSS_API_KEY=%s", b.apiKey)
	} else {
		p("     export SIGNALGATE_OSS_API_KEY=<the api_key of the credentials>")
	}
	p(`     curl -sS %s/v1/check -H "Authorization: Bearer $SIGNALGATE_OSS_API_KEY" \`, host)
	p(`       -H "Content-Type: application/json" \`)
	p(`       -d '{"user_id":"smoke-test","ip":"192.0.2.1","method":"signup","timestamp":"'"$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"'"}'`)
	p("")
	p("5. See it work end to end, on a throwaway tenant:")
	p("     docker compose run --rm demo")
	return bw.Flush()
}
