package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// durationSettings maps every duration variable to its role and its field.
// TestDurations_EveryFieldIsListed keeps it complete.
var durationSettings = map[string]struct {
	role  string // "serve" or "worker"
	field string
}{
	"REPLAY_MAX_AGE":    {"serve", "ReplayMaxAge"},
	"REPLAY_CLOCK_SKEW": {"serve", "ReplayClockSkew"},
}

// durationFields returns the names of the time.Duration fields of a
// configuration struct, through its embedded sections.
func durationFields(typ reflect.Type) []string {
	var out []string
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		switch {
		case f.Anonymous && f.Type.Kind() == reflect.Struct:
			out = append(out, durationFields(f.Type)...)
		case f.Type == reflect.TypeOf(time.Duration(0)):
			out = append(out, f.Name)
		}
	}
	return out
}

// TestDurations_EveryFieldIsListed: every duration of the Server and Worker
// sections (Common included) has its variable in durationSettings, so the
// strictness test below covers a duration added later.
func TestDurations_EveryFieldIsListed(t *testing.T) {
	listed := map[string]bool{}
	for _, s := range durationSettings {
		listed[s.role+"."+s.field] = true
	}
	seen := 0
	for role, typ := range map[string]reflect.Type{"serve": reflect.TypeOf(Server{}), "worker": reflect.TypeOf(Worker{})} {
		for _, f := range durationFields(typ) {
			seen++
			if !listed[role+"."+f] {
				t.Errorf("%s field %s is a duration without an entry in durationSettings", role, f)
			}
		}
	}
	if seen != len(durationSettings) {
		t.Errorf("%d duration fields, %d listed variables", seen, len(durationSettings))
	}
}

// loadRole loads the role's section.
func loadRole(role string) (any, error) {
	if role == "serve" {
		return LoadServer()
	}
	return LoadWorker()
}

// TestDurations_MalformedIsRefused: for every duration variable, unset (or
// empty) takes the default, a well-formed value is taken as given, and a
// malformed one is a boot error that names the variable and the value it
// got; none falls back to its default.
func TestDurations_MalformedIsRefused(t *testing.T) {
	malformed := []string{"soon", "30", "1d", "five minutes", "30 s", "1h-", "--1s"}
	for key, s := range durationSettings {
		t.Run(key, func(t *testing.T) {
			clearServerEnv(t)
			for k := range durationSettings {
				t.Setenv(k, "")
			}
			if _, err := loadRole(s.role); err != nil {
				t.Fatalf("unset: %v", err)
			}
			t.Setenv(key, "7s")
			cfg, err := loadRole(s.role)
			if err != nil {
				t.Fatalf("7s: %v", err)
			}
			if got := reflect.ValueOf(cfg).FieldByName(s.field).Interface(); got != 7*time.Second {
				t.Errorf("7s read as %v", got)
			}
			for _, v := range malformed {
				t.Setenv(key, v)
				_, err := loadRole(s.role)
				if err == nil {
					t.Errorf("%s=%q loaded", key, v)
					continue
				}
				if !strings.Contains(err.Error(), key+" must be") || !strings.Contains(err.Error(), `"`+v+`"`) {
					t.Errorf("%s=%q: %v, want the variable and the value named", key, v, err)
				}
			}
		})
	}
}
