package obs

import (
	"bufio"
	"io"
	"math"
	"strconv"
	"strings"
)

// ContentType is the media type of the Prometheus text exposition format
// that WriteText renders.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// WriteText renders every metric of p in the Prometheus text exposition
// format (version 0.0.4), sorted by name and, within a metric, by label
// values: a `# HELP` and a `# TYPE` line per metric, then its samples. A
// labeled metric with no series yet has no sample lines (Counter.Init makes
// a series at 0, as the roles do at boot for their enum labels); one
// without labels always has its line.
func WriteText(w io.Writer, p Process) error {
	bw := bufio.NewWriter(w)
	for _, m := range reg.metricsOf(p) {
		d := m.describe()
		bw.WriteString("# HELP ")
		bw.WriteString(d.Name)
		bw.WriteByte(' ')
		bw.WriteString(escapeHelp(d.Help))
		bw.WriteString("\n# TYPE ")
		bw.WriteString(d.Name)
		bw.WriteByte(' ')
		bw.WriteString(string(d.Kind))
		bw.WriteByte('\n')
		for _, s := range m.samples() {
			bw.WriteString(d.Name)
			bw.WriteString(s.suffix)
			if len(s.labels) > 0 {
				bw.WriteByte('{')
				for i, l := range s.labels {
					if i > 0 {
						bw.WriteByte(',')
					}
					bw.WriteString(l.name)
					bw.WriteString(`="`)
					bw.WriteString(escapeLabelValue(l.value))
					bw.WriteByte('"')
				}
				bw.WriteByte('}')
			}
			bw.WriteByte(' ')
			bw.WriteString(s.value)
			bw.WriteByte('\n')
		}
	}
	return bw.Flush()
}

// escapeHelp escapes a help text: backslash and line feed.
func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

// escapeLabelValue escapes a label value: backslash, double quote and line
// feed.
func escapeLabelValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func formatUint(v uint64) string { return strconv.FormatUint(v, 10) }

// formatFloat is the format's float text: Go's shortest representation,
// and +Inf, -Inf and NaN spelled as the format wants them.
func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
