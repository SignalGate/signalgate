package doccheck

import (
	"regexp"
	"strings"
	"testing"

	"github.com/SignalGate/signalgate/internal/obs"
)

// fencedBlocks returns the fenced code blocks of a Markdown file with
// their info strings.
func fencedBlocks(src string) (langs []string, bodies []string) {
	var cur []string
	in := false
	for _, l := range lines(src) {
		if !l.inCode {
			continue
		}
		if _, ok := fence(l.text); ok {
			if !in {
				in = true
				cur = nil
				langs = append(langs, l.lang)
				continue
			}
			in = false
			bodies = append(bodies, strings.Join(cur, "\n"))
			continue
		}
		cur = append(cur, l.text)
	}
	return langs, bodies
}

// proxyExamples returns the self-hosting guide's proxy example: the nginx
// configuration.
func proxyExamples(t *testing.T, src string) map[string]string {
	t.Helper()
	out := map[string]string{}
	langs, bodies := fencedBlocks(src)
	for i, lang := range langs {
		if lang == "nginx" {
			if _, dup := out[lang]; dup {
				t.Errorf("the self-hosting guide has two %s blocks", lang)
			}
			out[lang] = bodies[i]
		}
	}
	if _, ok := out["nginx"]; !ok {
		t.Error("the self-hosting guide has no nginx proxy example")
	}
	return out
}

// TestSelfHosting_ProxyExamplesExposeOnlyTheDataPlane: the proxy example
// never reaches the admin port, the ops port or an /admin path; it serves
// the versioned collector path, restricts /v1/check and /v1/log to the
// backends' addresses, caps bodies at the server's 64 KiB, rate-limits and
// answers everything else with 404.
func TestSelfHosting_ProxyExamplesExposeOnlyTheDataPlane(t *testing.T) {
	ex := proxyExamples(t, read(t, "docs/self-hosting.md"))
	forbidden := regexp.MustCompile(`8081|9090|/admin|SG_ADMIN_PORT`)
	for name, body := range ex {
		if m := forbidden.FindString(body); m != "" {
			t.Errorf("the %s proxy example names %s: the admin and ops ports are never proxied", name, m)
		}
	}
	for name, need := range map[string][]string{
		"nginx": {"location /v1/collector/ {", "location ~ ^/v1/(check|log)$ {", "deny all;", "client_max_body_size 64k;", "limit_req zone=", "return 404;", "proxy_pass http://server:8080;"},
	} {
		for _, n := range need {
			if !strings.Contains(ex[name], n) {
				t.Errorf("the %s proxy example lacks %q", name, n)
			}
		}
	}
	if strings.Count(ex["nginx"], "proxy_pass") != 2 {
		t.Error("the proxy example forwards exactly two routes: the collector path and the two calls")
	}
}

var metricCell = regexp.MustCompile("^`([a-z_]+)(?:\\{([a-z_,]+)\\})?`$")

// metricTables are the lines that open the self-hosting guide's metric
// tables, one per process.
var metricTables = map[obs.Process]string{
	obs.ProcessServe:  "The server exports:",
	obs.ProcessWorker: "The worker exports:",
}

// TestSelfHosting_MetricNames: the self-hosting guide's metric tables are
// the obs registry: after each process's opening line, one row per metric
// it exports, named with its label set in the first column.
func TestSelfHosting_MetricNames(t *testing.T) {
	doc := read(t, "docs/self-hosting.md")
	for _, p := range obs.Processes() {
		lead, ok := metricTables[p]
		if !ok {
			t.Errorf("no metric table of the self-hosting guide is named for %s", p)
			continue
		}
		i := strings.Index(doc, "\n"+lead+"\n\n|")
		if i < 0 {
			t.Errorf("the self-hosting guide has no table after %q", lead)
			continue
		}
		table, _, _ := strings.Cut(doc[i+len(lead)+3:], "\n\n")
		got := map[string]string{}
		for _, row := range tableRows(table)[1:] {
			m := metricCell.FindStringSubmatch(row[0])
			if m == nil {
				t.Errorf("the self-hosting guide's %s table has a row that names no metric: %q", p, row[0])
				continue
			}
			got[m[1]] = m[2]
		}
		want := map[string]string{}
		for _, d := range obs.Registered(p) {
			want[d.Name] = strings.Join(d.Labels, ",")
		}
		if len(want) == 0 {
			t.Errorf("the self-hosting guide has a table for %s, which has no metrics", p)
		}
		for n, l := range want {
			g, ok := got[n]
			switch {
			case !ok:
				t.Errorf("%s exports %s, which the self-hosting guide does not list", p, n)
			case g != l:
				t.Errorf("%s: the self-hosting guide gives the labels {%s}, the registry {%s}", n, g, l)
			}
		}
		for n := range got {
			if _, ok := want[n]; !ok {
				t.Errorf("the self-hosting guide lists %s for %s, which the registry does not export there", n, p)
			}
		}
	}
}
