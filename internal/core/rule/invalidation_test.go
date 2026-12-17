package rule

import (
	"testing"
)

type invalidationGrammarFixture struct {
	Contract          string `json:"contract"`
	Version           int    `json:"version"`
	Channel           string `json:"channel"`
	FullReloadMessage string `json:"full_reload_message"`
	Cases             []struct {
		Message string `json:"message"`
		Kind    string `json:"kind"`
		Tenant  string `json:"tenant"`
		Method  string `json:"method"`
		Note    string `json:"note"`
	} `json:"cases"`
}

func loadInvalidationGrammar(t *testing.T) invalidationGrammarFixture {
	t.Helper()
	var fx invalidationGrammarFixture
	loadFixture(t, "rule-invalidation-grammar.v1.json", &fx)
	if fx.Contract != "rule-invalidation-grammar" {
		t.Fatalf("wrong fixture loaded: contract = %q", fx.Contract)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("fixture must carry cases")
	}
	return fx
}

// TestParseInvalidation_GrammarFixture (subscriber side): ParseInvalidation
// reproduces every case of the grammar fixture: acme:login (partial), "*"
// (the only full reload), "*:" (a partial for tenant "*", not a full reload),
// a:b:c (the method keeps its colons) and colon-free messages (ignored).
func TestParseInvalidation_GrammarFixture(t *testing.T) {
	fx := loadInvalidationGrammar(t)
	if fx.FullReloadMessage != FullReloadMessage {
		t.Fatalf("fixture full_reload_message = %q, want %q", fx.FullReloadMessage, FullReloadMessage)
	}

	for _, tc := range fx.Cases {
		t.Run(tc.Message, func(t *testing.T) {
			kind, tenant, method := ParseInvalidation(tc.Message)
			if string(kind) != tc.Kind {
				t.Errorf("ParseInvalidation(%q) kind = %q, want %q (%s)", tc.Message, kind, tc.Kind, tc.Note)
			}
			if tc.Kind == string(InvalidationPartial) {
				if tenant != tc.Tenant {
					t.Errorf("ParseInvalidation(%q) tenant = %q, want %q", tc.Message, tenant, tc.Tenant)
				}
				if method != tc.Method {
					t.Errorf("ParseInvalidation(%q) method = %q, want %q", tc.Message, method, tc.Method)
				}
			} else if tenant != "" || method != "" {
				t.Errorf("ParseInvalidation(%q) non-partial must return empty tenant/method, got %q/%q",
					tc.Message, tenant, method)
			}
		})
	}
}

// TestParseInvalidation_RequiredCases pins the four load-bearing cases
// independently of the fixture file, so the grammar cannot drift even if the
// fixture loses cases.
func TestParseInvalidation_RequiredCases(t *testing.T) {
	cases := []struct {
		msg        string
		wantKind   InvalidationKind
		wantTenant string
		wantMethod string
	}{
		{"acme:login", InvalidationPartial, "acme", "login"},
		{"*", InvalidationFullReload, "", ""},
		// "*:" is a partial for tenant "*" and method "": the full-reload
		// check is an exact match on "*".
		{"*:", InvalidationPartial, "*", ""},
		// Everything after the first colon is the method.
		{"a:b:c", InvalidationPartial, "a", "b:c"},
	}

	for _, tc := range cases {
		kind, tenant, method := ParseInvalidation(tc.msg)
		if kind != tc.wantKind || tenant != tc.wantTenant || method != tc.wantMethod {
			t.Errorf("ParseInvalidation(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.msg, kind, tenant, method, tc.wantKind, tc.wantTenant, tc.wantMethod)
		}
	}
}
