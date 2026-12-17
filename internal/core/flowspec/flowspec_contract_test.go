package flowspec

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fixtureIssue struct {
	Field string `json:"field"`
	Issue string `json:"issue"`
}

type validateCase struct {
	Name          string                     `json:"name"`
	TenantID      string                     `json:"tenant_id"`
	FlowName      string                     `json:"flow_name"`
	Spec          json.RawMessage            `json:"spec"`
	SpecRaw       *string                    `json:"spec_raw"`
	RetentionDays *int                       `json:"retention_days"`
	Valid         bool                       `json:"valid"`
	Issues        []fixtureIssue             `json:"issues"`
	Expected      map[string]json.RawMessage `json:"expected"`
}

type flowspecValidateFixture struct {
	Contract                 string         `json:"contract"`
	Version                  int            `json:"version"`
	ValidateCases            []validateCase `json:"validate_cases"`
	DefaultRuleLifespanCases []struct {
		Schedule string `json:"schedule"`
		Expected string `json:"expected"`
	} `json:"default_rule_lifespan_cases"`
	DefaultWallClockBudgetCases []struct {
		Schedule string `json:"schedule"`
		Expected string `json:"expected"`
	} `json:"default_wall_clock_budget_cases"`
}

func loadFlowspecFixture(t *testing.T) flowspecValidateFixture {
	t.Helper()
	var fx flowspecValidateFixture
	loadFixture(t, "flowspec-validate.v1.json", &fx)
	if fx.Contract != "flowspec-validate-verdicts" {
		t.Fatalf("wrong fixture loaded: contract = %q", fx.Contract)
	}
	if len(fx.ValidateCases) == 0 || len(fx.DefaultRuleLifespanCases) == 0 || len(fx.DefaultWallClockBudgetCases) == 0 {
		t.Fatal("fixture must carry validate_cases, default_rule_lifespan_cases and default_wall_clock_budget_cases")
	}
	return fx
}

// raw returns the case's spec bytes: spec_raw verbatim when present.
func (c validateCase) raw() []byte {
	if c.SpecRaw != nil {
		return []byte(*c.SpecRaw)
	}
	return c.Spec
}

// limits returns the case's Limits: retention_days, 30 when absent.
func (c validateCase) limits() Limits {
	if c.RetentionDays != nil {
		return Limits{RetentionDays: *c.RetentionDays}
	}
	return Limits{RetentionDays: 30}
}

// TestFlowSpecValidate_ContractFixtureVerdicts: every fixture spec, decoded
// through the one wire path (Decode with its defaults, then Validate, then
// Canonical), gets the fixture's verdict; an invalid one reports exactly the
// fixture's issues in order, and a valid one stores the fixture's expected
// values. The admin write path and the worker loader both use it, so a spec
// the server accepts is never skipped by the worker.
func TestFlowSpecValidate_ContractFixtureVerdicts(t *testing.T) {
	fx := loadFlowspecFixture(t)
	names := map[string]bool{}

	for _, tc := range fx.ValidateCases {
		if names[tc.Name] {
			t.Fatalf("duplicate fixture case %q", tc.Name)
		}
		names[tc.Name] = true
		t.Run(tc.Name, func(t *testing.T) {
			key := FlowKey{TenantID: tc.TenantID, Name: tc.FlowName}
			spec, canonical, err := DecodeAndValidate(key, tc.raw(), tc.limits())

			if !tc.Valid {
				if err == nil {
					t.Fatal("fixture says invalid: DecodeAndValidate must reject")
				}
				ve, ok := AsValidationError(err)
				if !ok {
					t.Fatalf("error is not a *ValidationError: %T %v", err, err)
				}
				got := make([]fixtureIssue, 0, len(ve.Issues))
				for _, is := range ve.Issues {
					got = append(got, fixtureIssue{Field: is.Field, Issue: is.Code})
					if is.Message == "" {
						t.Errorf("issue %s/%s has no message", is.Field, is.Code)
					}
				}
				if !reflect.DeepEqual(got, tc.Issues) {
					t.Errorf("issues drifted:\n got: %+v\nwant: %+v\n(err: %v)", got, tc.Issues, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("fixture says valid: DecodeAndValidate must accept, got: %v", err)
			}

			// The key's tenant and name win over the JSON body.
			if spec.TenantID != tc.TenantID || spec.Name != tc.FlowName {
				t.Errorf("key = %v, want %s:%s", spec.Key(), tc.TenantID, tc.FlowName)
			}

			var stored map[string]json.RawMessage
			if err := json.Unmarshal(canonical, &stored); err != nil {
				t.Fatalf("canonical spec is not a JSON object: %v", err)
			}
			for field, want := range tc.Expected {
				if got, ok := stored[field]; !ok || !jsonEqual(t, got, want) {
					t.Errorf("stored %s = %s, want %s", field, got, want)
				}
			}

			// The stored form decodes back to the same spec and validates
			// again: the worker loads what the server stored.
			again, err := Decode(spec.Key(), canonical)
			if err != nil {
				t.Fatalf("Decode(Canonical(spec)) failed: %v", err)
			}
			if !reflect.DeepEqual(again, spec) {
				t.Errorf("canonical round trip changed the spec:\n got: %+v\nwant: %+v", again, spec)
			}
			if err := again.Validate(tc.limits()); err != nil {
				t.Errorf("the stored form no longer validates: %v", err)
			}
		})
	}
}

// jsonEqual compares two JSON values semantically.
func jsonEqual(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		t.Fatalf("bad JSON %s: %v", a, err)
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		t.Fatalf("bad JSON %s: %v", b, err)
	}
	return reflect.DeepEqual(va, vb)
}

// TestDefaultRuleLifespan_ContractFixture: the 1.5×schedule formula clamped
// to [1h, 30d] matches the fixture cases.
func TestDefaultRuleLifespan_ContractFixture(t *testing.T) {
	fx := loadFlowspecFixture(t)

	for _, tc := range fx.DefaultRuleLifespanCases {
		t.Run(tc.Schedule, func(t *testing.T) {
			schedule, err := time.ParseDuration(tc.Schedule)
			if err != nil {
				t.Fatal(err)
			}
			if got := DefaultRuleLifespan(schedule); got.String() != tc.Expected {
				t.Errorf("DefaultRuleLifespan(%s) = %s, want %s", tc.Schedule, got, tc.Expected)
			}
		})
	}
}

// TestDefaultWallClockBudget_ContractFixture: min(0.75 × schedule,
// schedule − 30s) clamped to [10s, 2h] matches the fixture cases.
func TestDefaultWallClockBudget_ContractFixture(t *testing.T) {
	fx := loadFlowspecFixture(t)

	for _, tc := range fx.DefaultWallClockBudgetCases {
		t.Run(tc.Schedule, func(t *testing.T) {
			schedule, err := time.ParseDuration(tc.Schedule)
			if err != nil {
				t.Fatal(err)
			}
			if got := DefaultWallClockBudget(schedule); got.String() != tc.Expected {
				t.Errorf("DefaultWallClockBudget(%s) = %s, want %s", tc.Schedule, got, tc.Expected)
			}
		})
	}
}

// TestFlowSpecWireKeys_CanonicalMatchesFixture: Canonical writes exactly the
// keys of testdata/flowspec-wire-keys.v1.json, in its order, every key present
// even at its zero value, and Keys() and the wire struct (the reader) are the
// same list. One struct is both producer and reader, so this pins the stored
// shape itself.
func TestFlowSpecWireKeys_CanonicalMatchesFixture(t *testing.T) {
	var fx struct {
		Contract string   `json:"contract"`
		Keys     []string `json:"keys"`
	}
	loadFixture(t, "flowspec-wire-keys.v1.json", &fx)
	if fx.Contract != "flowspec-wire-keys" || len(fx.Keys) == 0 {
		t.Fatalf("wrong fixture loaded: contract = %q, %d keys", fx.Contract, len(fx.Keys))
	}

	for name, s := range map[string]FlowSpec{"valid": validSpec(), "zero": {}} {
		b, err := Canonical(s)
		if err != nil {
			t.Fatalf("%s: Canonical: %v", name, err)
		}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		if _, err := dec.Token(); err != nil {
			t.Fatal(err)
		}
		var got []string
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, tok.(string))
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				t.Fatal(err)
			}
			if tok == "included_fields" && string(skip) == "null" {
				t.Errorf("%s: included_fields is written as null, want an array", name)
			}
		}
		if !reflect.DeepEqual(got, fx.Keys) {
			t.Errorf("%s: canonical keys (in order) drifted from flowspec-wire-keys.v1.json\n got: %v\nwant: %v", name, got, fx.Keys)
		}
	}

	if !reflect.DeepEqual(Keys(), fx.Keys) {
		t.Errorf("Keys() drifted from flowspec-wire-keys.v1.json\n got: %v\nwant: %v", Keys(), fx.Keys)
	}
	typ := reflect.TypeOf(wire{})
	tags := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		tags = append(tags, typ.Field(i).Tag.Get("json"))
	}
	if !reflect.DeepEqual(tags, fx.Keys) {
		t.Errorf("wire struct tags (in order) drifted from flowspec-wire-keys.v1.json\n got: %v\nwant: %v", tags, fx.Keys)
	}
}

// TestFlowSpec_JSONTagsAreTheWireKeys: the FlowSpec struct's own JSON tags
// (its documentation of the stored keys) name exactly the wire keys; the row
// metadata fields are never encoded.
func TestFlowSpec_JSONTagsAreTheWireKeys(t *testing.T) {
	typ := reflect.TypeOf(FlowSpec{})
	var tags []string
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		if tag == "-" {
			continue
		}
		tags = append(tags, tag)
	}
	want := map[string]bool{}
	for _, k := range Keys() {
		want[k] = true
	}
	got := map[string]bool{}
	for _, k := range tags {
		got[k] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FlowSpec JSON tags %v, want the wire keys %v", tags, Keys())
	}
}

// TestDecode_KeyWinsOverJSON: the row key's tenant and name override the
// values inside the JSON, and the row metadata is never encoded.
func TestDecode_KeyWinsOverJSON(t *testing.T) {
	s := validSpec()
	s.UpdatedAt = time.Date(2026, 7, 6, 0, 0, 0, 0, time.UTC)
	s.EnabledAt = time.Date(2026, 7, 6, 0, 0, 1, 0, time.UTC)
	b, err := Canonical(s)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(b) {
		t.Fatalf("canonical output is not valid JSON: %s", b)
	}

	key := FlowKey{TenantID: "zeta", Name: "other"}
	got, err := Decode(key, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Key() != key {
		t.Errorf("Decode key = %v, want %v", got.Key(), key)
	}
	if !got.UpdatedAt.IsZero() || !got.EnabledAt.IsZero() {
		t.Errorf("row metadata must not round-trip through the stored JSON, got %v / %v", got.UpdatedAt, got.EnabledAt)
	}
}

// TestParsePartial_MalformedDurations: an absent duration is nil (it takes
// its default), a present but malformed one is an `invalid` issue naming the
// field and the value.
func TestParsePartial_MalformedDurations(t *testing.T) {
	for _, field := range []string{"wall_clock_budget", "schedule", "rule_lifespan", "analysis_window"} {
		t.Run(field, func(t *testing.T) {
			raw := []byte(`{"` + field + `":"soon"}`)
			_, err := ParsePartial(raw)
			ve, ok := AsValidationError(err)
			if !ok {
				t.Fatalf("malformed %s must be a *ValidationError, got %v", field, err)
			}
			if len(ve.Issues) != 1 || ve.Issues[0].Field != field || ve.Issues[0].Code != IssueInvalid {
				t.Fatalf("issues = %+v, want one invalid issue on %s", ve.Issues, field)
			}
			if want := field + `: invalid duration "soon"`; !strings.HasPrefix(err.Error(), want) {
				t.Errorf("error = %q, want prefix %q", err.Error(), want)
			}
		})
	}
}

// TestParsePartial_ListsEveryUnknownKey: every unknown key is its own issue,
// sorted, so a client sees all of its typos at once.
func TestParsePartial_ListsEveryUnknownKey(t *testing.T) {
	_, err := ParsePartial([]byte(`{"method":"login","zeta":1,"heavy":false,"conversion_treshold":0.1}`))
	ve, ok := AsValidationError(err)
	if !ok {
		t.Fatalf("want a *ValidationError, got %v", err)
	}
	var got []string
	for _, is := range ve.Issues {
		if is.Code != IssueUnknownField {
			t.Errorf("issue %+v, want unknown_field", is)
		}
		got = append(got, is.Field)
	}
	if want := []string{"conversion_treshold", "heavy", "zeta"}; !reflect.DeepEqual(got, want) {
		t.Errorf("unknown keys = %v, want %v", got, want)
	}
}
