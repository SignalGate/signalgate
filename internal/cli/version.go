package cli

import (
	"fmt"
	"io"

	"github.com/SignalGate/signalgate/collector/browser"
	"github.com/SignalGate/signalgate/internal/cli/redact"
)

// VersionUsage is the help text of `signalgate version`.
const VersionUsage = `usage: signalgate version [--require-collector]

Prints the build version.
  --require-collector  exit 1 instead unless the binary embeds a collector
                       build (run make collector before building it) and the
                       previous-minor slot its release carries (empty for
                       0.1, the previous minor's last patch from 0.2 on),
                       with nothing else in previous/; release and smoke
                       builds run this
`

// collectorBundle returns the collector builds of this binary (a test
// seam).
var collectorBundle = browser.Embedded

// Version runs `signalgate version [--require-collector]` for a binary built
// at version. Without the flag it prints the version and never looks at the
// collector. With it, it prints the version only when the embedded
// collector passes (*browser.Bundle).Check, and otherwise writes the reason
// on stderr and returns 1. Any other argument is a usage error (2).
func Version(args []string, version string, stdout, stderr io.Writer) int {
	require := false
	switch {
	case len(args) == 0:
	case len(args) == 1 && (args[0] == "--require-collector" || args[0] == "-require-collector"):
		require = true
	case len(args) == 1 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help"):
		fmt.Fprint(stdout, VersionUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "signalgate version: unexpected arguments %s\n\n%s", redact.Quotes(args), VersionUsage)
		return 2
	}
	if require {
		b, err := collectorBundle()
		if err == nil {
			err = b.Check(version)
		}
		if err != nil {
			fmt.Fprintf(stderr, "signalgate version: %v\n", err)
			return 1
		}
	}
	if _, err := fmt.Fprintln(stdout, version); err != nil {
		fmt.Fprintf(stderr, "signalgate version: write: %v\n", err)
		return 1
	}
	return 0
}
