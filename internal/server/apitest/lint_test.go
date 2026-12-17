package apitest

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// docRaw is the API document's bytes.
func docRaw(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(DocFile())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// middlewareCodes is the middleware table, read from the source.
func middlewareCodes(t *testing.T) []string {
	t.Helper()
	codes, err := MiddlewareCodes()
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

// TestOpenAPI_Lint: docs/api/openapi.yaml loads and validates (Doc), and
// passes the style rules of Lint: unique operationIds, a summary and
// declared tags on every operation, the plane's error schema on every
// non-2xx response (but a 304 and the /readyz 503), no unused component,
// valid examples, and every code of the middleware table documented. make
// lint-openapi runs this test.
func TestOpenAPI_Lint(t *testing.T) {
	Doc(t)
	for _, p := range Lint(docRaw(t), middlewareCodes(t)) {
		t.Errorf("openapi lint: %s", p)
	}
}

// TestMiddlewareCodes_ReadsTheTable: the middleware table read from the
// source holds the data-plane and the admin codes.
func TestMiddlewareCodes_ReadsTheTable(t *testing.T) {
	codes := strings.Join(middlewareCodes(t), " ")
	for _, c := range []string{"VALIDATION_FAILED", "UNAUTHORIZED", "API_VERSION_UNSUPPORTED", "NOT_FOUND",
		"PAYLOAD_TOO_LARGE", "UNSUPPORTED_MEDIA_TYPE", "TIMESTAMP_OUT_OF_WINDOW", "INTERNAL_ERROR", "COLLECTOR_NOT_BUILT",
		"INVALID_PREDICATE", "FIELD_NOT_MINABLE", "NOT_YET_VISIBLE", "CONFLICT", "GUARD_TRIPPED", "RULE_AUTO_READONLY"} {
		if !strings.Contains(" "+codes+" ", " "+c+" ") {
			t.Errorf("the middleware table misses %s: %s", c, codes)
		}
	}
}

// TestOpenAPI_LintCatchesEachRule: each rule of Lint fails a copy of the
// document that breaks it, with its own message.
func TestOpenAPI_LintCatchesEachRule(t *testing.T) {
	raw := docRaw(t)
	codes := middlewareCodes(t)
	mutate := func(t *testing.T, f func(root map[string]any)) []byte {
		t.Helper()
		var root map[string]any
		if err := yaml.Unmarshal(raw, &root); err != nil {
			t.Fatal(err)
		}
		f(root)
		out, err := yaml.Marshal(root)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	op := func(root map[string]any, path, method string) map[string]any {
		return asMap(asMap(asMap(root["paths"])[path])[method])
	}
	for _, tc := range []struct {
		name   string
		mutate func(root map[string]any)
		codes  []string
		want   string
	}{
		{"a duplicated operationId", func(root map[string]any) {
			op(root, "/v1/log", "post")["operationId"] = "check"
		}, nil, "operationId check is used by 2 operations: POST /v1/check, POST /v1/log"},
		{"a missing operationId", func(root map[string]any) {
			delete(op(root, "/healthz", "get"), "operationId")
		}, nil, "GET /healthz has no operationId"},
		{"a missing summary", func(root map[string]any) {
			delete(op(root, "/healthz", "get"), "summary")
		}, nil, "GET /healthz has no summary"},
		{"no tag", func(root map[string]any) {
			delete(op(root, "/healthz", "get"), "tags")
		}, nil, "GET /healthz has no tag"},
		{"an undeclared tag", func(root map[string]any) {
			op(root, "/healthz", "get")["tags"] = []any{"nowhere"}
		}, nil, "GET /healthz has the tag nowhere, which the document's tags list does not declare"},
		{"an orphan component", func(root map[string]any) {
			asMap(asMap(root["components"])["schemas"])["Orphan"] = map[string]any{"type": "string"}
		}, nil, "the component schemas/Orphan is not used"},
		{"an error response without the error schema", func(root map[string]any) {
			asMap(op(root, "/v1/check", "post")["responses"])["400"] = map[string]any{
				"description": "bad",
				"headers":     map[string]any{"X-Request-Id": map[string]any{"$ref": "#/components/headers/RequestId"}},
				"content":     map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}},
			}
		}, nil, "POST /v1/check: the 400 response does not carry the data plane's error body #/components/schemas/Error (it has no error schema)"},
		{"an admin error response on the data plane's schema", func(root map[string]any) {
			asMap(op(root, "/admin/v1/tenants", "post")["responses"])["400"] = map[string]any{"$ref": "#/components/responses/ValidationFailed"}
		}, nil, "POST /admin/v1/tenants: the 400 response does not carry the admin plane's error body #/components/schemas/AdminError (it has #/components/schemas/Error)"},
		{"a 304 with a body", func(root map[string]any) {
			asMap(asMap(op(root, "/v1/collector.js", "get")["responses"])["304"])["content"] = map[string]any{"text/javascript": map[string]any{}}
		}, nil, "GET /v1/collector.js: the 304 response has a body"},
		{"an invalid example", func(root map[string]any) {
			user := asMap(asMap(asMap(asMap(asMap(root["components"])["schemas"])["DataPlaneRequest"])["properties"])["user_id"])
			user["example"] = 5
		}, nil, "the document does not validate (examples included)"},
		{"an undocumented middleware code", func(map[string]any) {}, append(append([]string(nil), codes...), "MADE_UP_CODE"),
			"the middleware error code MADE_UP_CODE is not documented by any operation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := codes
			if tc.codes != nil {
				c = tc.codes
			}
			problems := Lint(mutate(t, tc.mutate), c)
			found := false
			for _, p := range problems {
				found = found || strings.Contains(p, tc.want)
			}
			if !found {
				t.Errorf("Lint misses %q; it reports %q", tc.want, problems)
			}
		})
	}
	t.Run("the unmutated copy", func(t *testing.T) {
		if problems := Lint(mutate(t, func(map[string]any) {}), codes); len(problems) > 0 {
			t.Errorf("a round trip through YAML is clean: %q", problems)
		}
	})
}
