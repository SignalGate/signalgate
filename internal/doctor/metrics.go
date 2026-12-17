package doctor

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// sample is one sample line of the Prometheus text format: a metric name,
// its labels and its value.
type sample struct {
	name   string
	labels map[string]string
	value  float64
}

// maxMetricsBytes bounds the /metrics answer doctor reads.
const maxMetricsBytes = 8 << 20

// parseMetrics reads the samples of a Prometheus text exposition (format
// 0.0.4, as internal/obs writes it): comment lines are skipped, each other
// line is `name[{label="value",...}] value [timestamp]`. A line it cannot
// read is an error naming its number.
func parseMetrics(r io.Reader) ([]sample, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxMetricsBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var out []sample
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := parseSample(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", n, err)
		}
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseSample(line string) (sample, error) {
	s := sample{labels: map[string]string{}}
	i := strings.IndexAny(line, "{ ")
	if i <= 0 {
		return s, errors.New("no metric name and value")
	}
	s.name, line = line[:i], line[i:]
	if strings.HasPrefix(line, "{") {
		rest, err := parseLabels(line[1:], s.labels)
		if err != nil {
			return s, err
		}
		line = rest
	}
	fields := strings.Fields(line)
	if len(fields) < 1 || len(fields) > 2 {
		return s, errors.New("not one value (and a timestamp)")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return s, fmt.Errorf("value of %s is not a number", s.name)
	}
	s.value = v
	return s, nil
}

// parseLabels reads `label="value",...}` into labels and returns what
// follows the closing brace.
func parseLabels(s string, labels map[string]string) (string, error) {
	for {
		s = strings.TrimLeft(s, " ")
		if strings.HasPrefix(s, "}") {
			return s[1:], nil
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || len(s) < eq+2 || s[eq+1] != '"' {
			return "", errors.New("a malformed label")
		}
		name := strings.TrimSpace(s[:eq])
		s = s[eq+2:]
		var b strings.Builder
		closed := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				i++
				switch s[i] {
				case 'n':
					b.WriteByte('\n')
				default:
					b.WriteByte(s[i])
				}
				continue
			}
			if c == '"' {
				s, closed = s[i+1:], true
				break
			}
			b.WriteByte(c)
		}
		if !closed {
			return "", errors.New("an unterminated label value")
		}
		labels[name] = b.String()
		s = strings.TrimLeft(s, " ")
		if strings.HasPrefix(s, ",") {
			s = s[1:]
		}
	}
}

// metricValue returns the value of the unlabeled sample name, false when
// there is none.
func metricValue(samples []sample, name string) (float64, bool) {
	for _, s := range samples {
		if s.name == name && len(s.labels) == 0 {
			return s.value, true
		}
	}
	return 0, false
}

// labeledValue returns the value of the sample name whose only label is
// label, with that label's value; false when there is none or there are
// several (a gauge with one series by design).
func labeledValue(samples []sample, name, label string) (value float64, labelValue string, ok bool) {
	for _, s := range samples {
		if s.name != name {
			continue
		}
		v, has := s.labels[label]
		if ok || !has || len(s.labels) != 1 {
			return 0, "", false
		}
		value, labelValue, ok = s.value, v, true
	}
	return value, labelValue, ok
}
