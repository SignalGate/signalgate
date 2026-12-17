package obs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// family is one metric of a parsed exposition.
type family struct {
	name, help, kind string
	samples          []parsedSample
}

type parsedSample struct {
	name   string // with the histogram suffix
	labels map[string]string
	order  []string // label names in the order written
	value  float64
}

var (
	metricNameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNameRE  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// parseExposition parses Prometheus text format 0.0.4 strictly enough to
// catch an encoder bug: every line is a HELP, a TYPE or a sample; each
// metric has HELP then TYPE once, before its samples; metric and label
// names are valid; label values are quoted with only \\, \" and \n
// escapes; values are floats; families appear once, sorted by name.
func parseExposition(t *testing.T, text string) []*family {
	t.Helper()
	require.True(t, text == "" || strings.HasSuffix(text, "\n"), "the exposition ends with a line feed")
	var out []*family
	var cur *family
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if text == "" {
			break
		}
		where := fmt.Sprintf("line %d %q", i+1, line)
		switch {
		case strings.HasPrefix(line, "# HELP "):
			rest := strings.TrimPrefix(line, "# HELP ")
			name, help, ok := strings.Cut(rest, " ")
			require.True(t, ok, where)
			require.Regexp(t, metricNameRE, name, where)
			for _, f := range out {
				require.NotEqual(t, f.name, name, "%s: a second HELP for %s", where, name)
			}
			if cur != nil {
				require.Less(t, cur.name, name, "%s: families sorted by name", where)
			}
			cur = &family{name: name, help: unescapeHelp(t, help)}
			out = append(out, cur)
		case strings.HasPrefix(line, "# TYPE "):
			require.NotNil(t, cur, "%s: TYPE before HELP", where)
			name, kind, ok := strings.Cut(strings.TrimPrefix(line, "# TYPE "), " ")
			require.True(t, ok, where)
			require.Equal(t, cur.name, name, where)
			require.Empty(t, cur.kind, "%s: a second TYPE", where)
			require.Contains(t, []string{"counter", "gauge", "histogram"}, kind, where)
			require.Empty(t, cur.samples, "%s: TYPE after a sample", where)
			cur.kind = kind
		case strings.HasPrefix(line, "#"):
			t.Fatalf("%s: unexpected comment", where)
		default:
			require.NotNil(t, cur, "%s: a sample before any HELP", where)
			require.NotEmpty(t, cur.kind, "%s: a sample before TYPE", where)
			s := parseSample(t, where, line)
			base := s.name
			if cur.kind == "histogram" {
				for _, suffix := range []string{"_bucket", "_sum", "_count"} {
					if strings.HasSuffix(s.name, suffix) {
						base = strings.TrimSuffix(s.name, suffix)
						break
					}
				}
				require.NotEqual(t, s.name, base, "%s: a histogram sample needs _bucket, _sum or _count", where)
			}
			require.Equal(t, cur.name, base, "%s: a sample of another family", where)
			cur.samples = append(cur.samples, s)
		}
	}
	return out
}

func parseSample(t *testing.T, where, line string) parsedSample {
	t.Helper()
	s := parsedSample{labels: map[string]string{}}
	i := strings.IndexAny(line, "{ ")
	require.Positive(t, i, where)
	s.name = line[:i]
	require.Regexp(t, metricNameRE, s.name, where)
	rest := line[i:]
	if rest[0] == '{' {
		rest = rest[1:]
		for {
			eq := strings.IndexByte(rest, '=')
			require.Positive(t, eq, "%s: label name", where)
			name := rest[:eq]
			require.Regexp(t, labelNameRE, name, where)
			_, dup := s.labels[name]
			require.False(t, dup, "%s: label %s twice", where, name)
			rest = rest[eq+1:]
			require.True(t, strings.HasPrefix(rest, `"`), "%s: quoted label value", where)
			rest = rest[1:]
			var b strings.Builder
			for {
				require.NotEmpty(t, rest, "%s: unterminated label value", where)
				c := rest[0]
				rest = rest[1:]
				if c == '"' {
					break
				}
				if c == '\\' {
					require.NotEmpty(t, rest, where)
					switch rest[0] {
					case '\\':
						b.WriteByte('\\')
					case '"':
						b.WriteByte('"')
					case 'n':
						b.WriteByte('\n')
					default:
						t.Fatalf("%s: unknown escape \\%c", where, rest[0])
					}
					rest = rest[1:]
					continue
				}
				require.NotEqual(t, byte('\n'), c, where)
				b.WriteByte(c)
			}
			s.labels[name] = b.String()
			s.order = append(s.order, name)
			if strings.HasPrefix(rest, ",") {
				rest = rest[1:]
				continue
			}
			require.True(t, strings.HasPrefix(rest, "}"), "%s: labels end with }", where)
			rest = rest[1:]
			break
		}
	}
	require.True(t, strings.HasPrefix(rest, " "), "%s: one space before the value", where)
	v, err := strconv.ParseFloat(rest[1:], 64)
	require.NoError(t, err, "%s: the value", where)
	s.value = v
	return s
}

func unescapeHelp(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		require.Less(t, i+1, len(s), "a trailing backslash in HELP")
		i++
		switch s[i] {
		case '\\':
			b.WriteByte('\\')
		case 'n':
			b.WriteByte('\n')
		default:
			t.Fatalf("unknown HELP escape \\%c", s[i])
		}
	}
	return b.String()
}

// checkHistograms checks every histogram family: per label set, buckets
// with increasing le and non-decreasing counts, a +Inf bucket equal to
// _count, and one _sum.
func checkHistograms(t *testing.T, fams []*family) {
	t.Helper()
	for _, f := range fams {
		if f.kind != "histogram" {
			continue
		}
		type set struct {
			les     []float64
			counts  []float64
			count   float64
			sums    int
			counts1 int
		}
		sets := map[string]*set{}
		keyOf := func(s parsedSample) string {
			var parts []string
			for _, n := range s.order {
				if n != "le" {
					parts = append(parts, n+"="+s.labels[n])
				}
			}
			return strings.Join(parts, ",")
		}
		for _, s := range f.samples {
			k := keyOf(s)
			if sets[k] == nil {
				sets[k] = &set{}
			}
			st := sets[k]
			switch {
			case strings.HasSuffix(s.name, "_bucket"):
				le, err := strconv.ParseFloat(s.labels["le"], 64)
				require.NoError(t, err, "%s le", f.name)
				require.Equal(t, "le", s.order[len(s.order)-1], "%s: le is the last label", f.name)
				st.les = append(st.les, le)
				st.counts = append(st.counts, s.value)
			case strings.HasSuffix(s.name, "_sum"):
				st.sums++
			case strings.HasSuffix(s.name, "_count"):
				st.count = s.value
				st.counts1++
			}
		}
		require.NotEmpty(t, sets, "%s has no series", f.name)
		for k, st := range sets {
			require.Equal(t, 1, st.sums, "%s{%s}: one _sum", f.name, k)
			require.Equal(t, 1, st.counts1, "%s{%s}: one _count", f.name, k)
			require.NotEmpty(t, st.les, "%s{%s}: buckets", f.name, k)
			require.True(t, math.IsInf(st.les[len(st.les)-1], 1), "%s{%s}: the last bucket is +Inf", f.name, k)
			for i := 1; i < len(st.les); i++ {
				require.Greater(t, st.les[i], st.les[i-1], "%s{%s}: le increases", f.name, k)
				require.GreaterOrEqual(t, st.counts[i], st.counts[i-1], "%s{%s}: cumulative counts", f.name, k)
			}
			require.Equal(t, st.count, st.counts[len(st.counts)-1], "%s{%s}: +Inf equals _count", f.name, k)
		}
	}
}

// scrape renders p and parses it.
func scrape(t *testing.T, p Process) []*family {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, WriteText(&buf, p))
	fams := parseExposition(t, buf.String())
	checkHistograms(t, fams)
	return fams
}

// TestWriteText_EveryProcessParses: each process's exposition parses and
// holds exactly its registered metrics, with their help and type, after
// samples were recorded in every metric (labels included).
func TestWriteText_EveryProcessParses(t *testing.T) {
	M.CheckRequests.Inc("block")
	M.CheckLatency.Observe(0.0012)
	M.EnvelopesRejected.Inc("decrypt")
	M.RulesyncReloads.Inc("periodic", "ok")
	M.FlowRuns.Inc("expo-tenant", "expo-flow", "ok")
	M.FlowRunDuration.ObserveDuration(1500*time.Millisecond, "mine")
	M.FlowRunDuration.ObserveDuration(3*time.Millisecond, "notify")
	M.DatasetRowsLoaded.Set(1234, "expo-tenant", "expo-flow")
	defer M.DatasetRowsLoaded.Delete("expo-tenant", "expo-flow")
	release := M.SinkQueueDepth.SetFunc(func() float64 { return 17 })
	defer release()

	for _, p := range Processes() {
		fams := scrape(t, p)
		var names []string
		for _, f := range fams {
			names = append(names, f.name)
		}
		var want []string
		byName := map[string]Desc{}
		for _, d := range Registered(p) {
			want = append(want, d.Name)
			byName[d.Name] = d
		}
		require.Equal(t, want, names, "%s exports exactly its registered metrics", p)
		for _, f := range fams {
			d := byName[f.name]
			assert.Equal(t, d.Help, f.help)
			assert.Equal(t, string(d.Kind), f.kind)
			for _, s := range f.samples {
				var labels []string
				for _, n := range s.order {
					if n != "le" {
						labels = append(labels, n)
					}
				}
				if len(d.Labels) == 0 {
					assert.Empty(t, labels, "%s takes no labels", f.name)
				} else {
					assert.Equal(t, d.Labels, labels, "%s: its fixed label set, in order", f.name)
				}
			}
			if len(d.Labels) == 0 {
				assert.NotEmpty(t, f.samples, "%s without labels always has a sample", f.name)
			}
		}
	}

	serve := index(scrape(t, ProcessServe))
	assert.Equal(t, 17.0, valueOf(t, serve["sink_queue_depth"], nil))
	assert.GreaterOrEqual(t, valueOf(t, serve["check_requests_total"], map[string]string{"verdict": "block"}), 1.0)
	worker := index(scrape(t, ProcessWorker))
	assert.Equal(t, 1234.0, valueOf(t, worker["worker_dataset_rows_loaded"], map[string]string{"tenant": "expo-tenant", "flow": "expo-flow"}))
	assert.GreaterOrEqual(t, valueOf(t, worker["worker_flow_run_duration_seconds"],
		map[string]string{"step": "mine", "le": "5"}), 1.0, "1.5 s counts in the 5 s bucket")
}

// TestWriteText_Escaping: label values with a backslash, a double quote and
// a line feed, and a help text with a backslash and a line feed, are
// escaped, and parse back to the values recorded; series are ordered.
func TestWriteText_Escaping(t *testing.T) {
	p := Process(testName("process")) // a process of its own, also under -count
	name := testName("total")
	c := newCounter(p, name, "a help \\ text\nwith a line feed", "value")
	c.Inc(`back\slash`)
	c.Add(2, `a "quoted" value`)
	c.Add(3, "two\nlines")
	c.Inc("")

	fams := scrape(t, p)
	require.Len(t, fams, 1)
	assert.Equal(t, "a help \\ text\nwith a line feed", fams[0].help)
	got := map[string]float64{}
	var order []string
	for _, s := range fams[0].samples {
		got[s.labels["value"]] = s.value
		order = append(order, s.labels["value"])
	}
	assert.Equal(t, map[string]float64{`back\slash`: 1, `a "quoted" value`: 2, "two\nlines": 3, "": 1}, got)
	assert.True(t, sort.StringsAreSorted(order), "series in label order: %q", order)

	var buf bytes.Buffer
	require.NoError(t, WriteText(&buf, p))
	assert.Contains(t, buf.String(), name+`{value="back\\slash"} 1`)
	assert.Contains(t, buf.String(), name+`{value="a \"quoted\" value"} 2`)
	assert.Contains(t, buf.String(), name+`{value="two\nlines"} 3`)
}

// TestFormatFloat: the special values are spelled as the format wants.
func TestFormatFloat(t *testing.T) {
	assert.Equal(t, "+Inf", formatFloat(math.Inf(1)))
	assert.Equal(t, "-Inf", formatFloat(math.Inf(-1)))
	assert.Equal(t, "NaN", formatFloat(math.NaN()))
	assert.Equal(t, "0.0005", formatFloat(0.0005))
	assert.Equal(t, "1e+06", formatFloat(1e6))
	assert.Equal(t, "42", formatFloat(42))
}

func index(fams []*family) map[string]*family {
	out := map[string]*family{}
	for _, f := range fams {
		out[f.name] = f
	}
	return out
}

// valueOf returns the value of f's sample whose labels equal want (nil:
// none).
func valueOf(t *testing.T, f *family, want map[string]string) float64 {
	t.Helper()
	require.NotNil(t, f)
	for _, s := range f.samples {
		if len(s.labels) != len(want) {
			continue
		}
		match := true
		for k, v := range want {
			if s.labels[k] != v {
				match = false
			}
		}
		if match {
			return s.value
		}
	}
	t.Fatalf("%s has no sample %v", f.name, want)
	return 0
}

// TestOpsHandler: GET /metrics renders the process's metrics with the text
// format's content type; HEAD has no body; other methods are 405; the
// worker's /healthz follows its liveness check; serve has no /healthz on
// the ops listener; any other path is 404.
func TestOpsHandler(t *testing.T) {
	healthy := true
	worker := httptest.NewServer(OpsHandler(ProcessWorker, func() error {
		if healthy {
			return nil
		}
		return errors.New("the heartbeat is stale")
	}))
	defer worker.Close()
	serve := httptest.NewServer(OpsHandler(ProcessServe, nil))
	defer serve.Close()

	get := func(method, url string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(method, url, nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, resp.Header, string(body)
	}

	status, h, body := get(http.MethodGet, serve.URL+"/metrics")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, ContentType, h.Get("Content-Type"))
	assert.Equal(t, "no-store", h.Get("Cache-Control"))
	fams := parseExposition(t, body)
	checkHistograms(t, fams)
	assert.Len(t, fams, len(Registered(ProcessServe)))
	assert.NotContains(t, body, "worker_", "serve exports only its own metrics")

	status, _, body = get(http.MethodHead, serve.URL+"/metrics")
	assert.Equal(t, http.StatusOK, status)
	assert.Empty(t, body)

	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		status, h, _ = get(m, serve.URL+"/metrics")
		assert.Equal(t, http.StatusMethodNotAllowed, status, m)
		assert.Equal(t, "GET, HEAD", h.Get("Allow"))
	}
	status, _, _ = get(http.MethodGet, serve.URL+"/healthz")
	assert.Equal(t, http.StatusNotFound, status, "serve's liveness is the data listener's /healthz")
	status, _, _ = get(http.MethodGet, serve.URL+"/")
	assert.Equal(t, http.StatusNotFound, status)

	status, _, body = get(http.MethodGet, worker.URL+"/metrics")
	assert.Equal(t, http.StatusOK, status)
	assert.Len(t, parseExposition(t, body), len(Registered(ProcessWorker)))
	assert.NotContains(t, body, "check_requests_total", "the worker exports only its own metrics")

	status, h, body = get(http.MethodGet, worker.URL+"/healthz")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "application/json", h.Get("Content-Type"))
	assert.JSONEq(t, `{"status":"ok"}`, body)
	healthy = false
	status, _, body = get(http.MethodGet, worker.URL+"/healthz")
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.JSONEq(t, `{"status":"unhealthy","reason":"the heartbeat is stale"}`, body)
	status, _, _ = get(http.MethodPost, worker.URL+"/healthz")
	assert.Equal(t, http.StatusMethodNotAllowed, status)
}

// TestHeartbeatLiveness: healthy while the heartbeat is younger than the
// limit, unhealthy from the limit on, with a reason naming both.
func TestHeartbeatLiveness(t *testing.T) {
	beat := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	now := beat
	live := HeartbeatLiveness(func() time.Time { return beat }, 30*time.Second, func() time.Time { return now })
	assert.NoError(t, live())
	now = beat.Add(29 * time.Second)
	assert.NoError(t, live())
	now = beat.Add(30 * time.Second)
	err := live()
	require.Error(t, err)
	assert.Equal(t, "the last reconcile pass that loaded the flows ended 30s ago, more than 30s", err.Error())
}
