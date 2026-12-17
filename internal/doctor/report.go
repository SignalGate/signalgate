package doctor

import (
	"fmt"
	"io"
	"strings"
)

// Severity is how much a finding matters.
type Severity string

// The severities, in the order the summary counts them.
const (
	// SeverityOK: the check passed.
	SeverityOK Severity = "ok"
	// SeverityInfo: worth knowing, nothing to fix.
	SeverityInfo Severity = "info"
	// SeverityWarn: something to fix soon; exit 1 only with --strict.
	SeverityWarn Severity = "warn"
	// SeverityError: something broken; exit 1.
	SeverityError Severity = "error"
	// SeveritySkipped: the check could not run (an optional source did not
	// answer, or nothing to check with); the message says why.
	SeveritySkipped Severity = "skipped"
)

// Severities lists every severity, in the summary's order.
func Severities() []Severity {
	return []Severity{SeverityOK, SeverityInfo, SeverityWarn, SeverityError, SeveritySkipped}
}

// The checks, in the order doctor runs them.
const (
	CheckAdmin         = "admin"
	CheckReadiness     = "readiness"
	CheckVersion       = "version"
	CheckSchema        = "schema"
	CheckKeyring       = "keyring"
	CheckEnvelopeShare = "envelope_share"
	CheckCollector     = "collector"
	CheckClock         = "clock"
	CheckRetention     = "retention"
	CheckSink          = "sink"
	CheckWorker        = "worker"
	CheckRoundTrip     = "round_trip"
)

// Checks lists every check, in the order doctor runs them.
func Checks() []string {
	return []string{CheckAdmin, CheckReadiness, CheckVersion, CheckSchema, CheckKeyring, CheckEnvelopeShare,
		CheckCollector, CheckClock, CheckRetention, CheckSink, CheckWorker, CheckRoundTrip}
}

// Finding is one result of a check. ID names the finding's kind
// (<check>.<what>, stable across releases), Fix what to do about it ("" for
// an ok finding).
type Finding struct {
	ID       string   `json:"id"`
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// Targets are the URLs a run talked to, as messages print them.
type Targets struct {
	AdminURL     string `json:"admin_url"`
	URL          string `json:"url"`
	WorkerOpsURL string `json:"worker_ops_url"`
}

// Report is the outcome of a run: --output json prints it as it is.
type Report struct {
	// Version is the doctor's own version; ServerVersion the server's, ""
	// when the status could not be read.
	Version       string           `json:"version"`
	ServerVersion string           `json:"server_version"`
	Targets       Targets          `json:"targets"`
	Findings      []Finding        `json:"findings"`
	Summary       map[Severity]int `json:"summary"`
}

func newReport(version, serverVersion string, t Targets, findings []Finding) Report {
	r := Report{Version: version, ServerVersion: serverVersion, Targets: t, Findings: findings, Summary: map[Severity]int{}}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	for _, s := range Severities() {
		r.Summary[s] = 0
	}
	for _, f := range findings {
		r.Summary[f.Severity]++
	}
	return r
}

// exitCode is 1 with an error finding (with strict, also with a warning),
// else 0.
func (r Report) exitCode(strict bool) int {
	if r.Summary[SeverityError] > 0 || (strict && r.Summary[SeverityWarn] > 0) {
		return 1
	}
	return 0
}

// writeTable prints the report for a terminal: a header with the targets,
// one block per finding (the severity, the check and the message, then the
// fix on its own line), and the summary.
func (r Report) writeTable(w io.Writer) {
	fmt.Fprintf(w, "signalgate doctor %s: admin plane %s, data plane %s, worker ops %s\n", r.Version,
		r.Targets.AdminURL, r.Targets.URL, r.Targets.WorkerOpsURL)
	if r.ServerVersion != "" {
		fmt.Fprintf(w, "server %s\n", r.ServerVersion)
	}
	fmt.Fprintln(w)
	for _, f := range r.Findings {
		fmt.Fprintf(w, "%-8s %-15s %s\n", strings.ToUpper(string(f.Severity)), f.Check, f.Message)
		if f.Fix != "" {
			fmt.Fprintf(w, "%-8s %-15s fix: %s\n", "", "", f.Fix)
		}
	}
	fmt.Fprintln(w)
	var parts []string
	for _, s := range Severities() {
		parts = append(parts, fmt.Sprintf("%d %s", r.Summary[s], s))
	}
	fmt.Fprintf(w, "%d findings: %s\n", len(r.Findings), strings.Join(parts, ", "))
}
