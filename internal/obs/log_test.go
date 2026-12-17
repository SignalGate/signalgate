package obs

import (
	"bytes"
	"encoding/json"
	"log"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewLogger_Attributes: every JSON record is one object carrying the
// subcommand as service and the version.
func TestNewLogger_Attributes(t *testing.T) {
	for _, service := range []string{"serve", "worker", "migrate"} {
		t.Run(service, func(t *testing.T) {
			var buf bytes.Buffer
			NewLogger(&buf, "info", "json", "v1.2.3", service).Info("hello", slog.String("k", "v"))

			var rec map[string]any
			require.NoError(t, json.Unmarshal(buf.Bytes(), &rec), "not one JSON record: %s", buf.String())
			assert.Equal(t, service, rec["service"])
			assert.Equal(t, "v1.2.3", rec["version"])
			assert.Equal(t, "hello", rec["msg"])
			assert.Equal(t, "v", rec["k"])
			assert.NotContains(t, rec, "component", "the subcommand is the service attribute")
			assert.NotContains(t, rec, "source", "source is added only at debug")
		})
	}
}

// TestNewLogger_Formats: LOG_FORMAT=text writes slog's key=value lines with
// the same attributes; json (any case) and an unknown value write JSON.
func TestNewLogger_Formats(t *testing.T) {
	var buf bytes.Buffer
	NewLogger(&buf, "info", "text", "dev", "worker").Info("hello", slog.String("k", "v w"))
	line := buf.String()
	assert.True(t, strings.HasPrefix(line, "time="), "a text record: %s", line)
	for _, want := range []string{"level=INFO", "msg=hello", `k="v w"`, "service=worker", "version=dev"} {
		assert.Contains(t, line, want)
	}
	assert.Equal(t, 1, strings.Count(line, "\n"), "one line per record")

	for _, format := range []string{"json", "JSON", "", "bogus"} {
		buf.Reset()
		NewLogger(&buf, "info", format, "dev", "serve").Info("hello")
		var rec map[string]any
		assert.NoError(t, json.Unmarshal(buf.Bytes(), &rec), "format %q writes JSON: %s", format, buf.String())
	}
}

// TestNewLogger_Levels: the level filters records, and debug adds the source
// location.
func TestNewLogger_Levels(t *testing.T) {
	cases := []struct {
		level     string
		wantDebug bool
		wantInfo  bool
		wantWarn  bool
	}{
		{"debug", true, true, true},
		{"DEBUG", true, true, true},
		{"info", false, true, true},
		{"", false, true, true},
		{"bogus", false, true, true},
		{"warn", false, false, true},
		{"warning", false, false, true},
		{"error", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.level, func(t *testing.T) {
			var buf bytes.Buffer
			l := NewLogger(&buf, tc.level, "json", "dev", "serve")
			l.Debug("d")
			l.Info("i")
			l.Warn("w")
			out := buf.String()
			assert.Equal(t, tc.wantDebug, strings.Contains(out, `"msg":"d"`), "debug record")
			assert.Equal(t, tc.wantInfo, strings.Contains(out, `"msg":"i"`), "info record")
			assert.Equal(t, tc.wantWarn, strings.Contains(out, `"msg":"w"`), "warn record")
			assert.Equal(t, tc.wantDebug, strings.Contains(out, `"source"`), "source only at debug")
		})
	}
}

// TestParseLevel: the four levels in any case and warning; anything else
// is an error naming the accepted values.
func TestParseLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "Info": slog.LevelInfo, "WARN": slog.LevelWarn,
		"warning": slog.LevelWarn, "error": slog.LevelError,
	} {
		got, err := ParseLevel(in)
		assert.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "trace", "fatal", "inf"} {
		_, err := ParseLevel(bad)
		if assert.Error(t, err, bad) {
			assert.Contains(t, err.Error(), "debug, info, warn, error")
		}
	}
	assert.True(t, ValidFormat("json"))
	assert.True(t, ValidFormat("Text"))
	assert.False(t, ValidFormat("logfmt"))
	assert.False(t, ValidFormat(""))
}

// TestSetupLogger_RoutesTheLogPackage: after SetupLogger, a library that
// writes through the standard log package lands in the same handler, one
// record in the chosen format (no stray plain-text line).
func TestSetupLogger_RoutesTheLogPackage(t *testing.T) {
	var buf bytes.Buffer
	useDefaultLogger(t, NewLogger(&buf, "info", "json", "dev", "worker"))
	log.Printf("from a library: %d", 7)
	var rec map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &rec), "the log package's line is a JSON record: %s", buf.String())
	assert.Equal(t, "from a library: 7", rec["msg"])
	assert.Equal(t, "worker", rec["service"])
}

// TestFlowLogger_Tags: FlowLogger adds flow and tenant_id to the default
// logger's attributes.
func TestFlowLogger_Tags(t *testing.T) {
	var buf bytes.Buffer
	useDefaultLogger(t, NewLogger(&buf, "info", "json", "dev", "worker"))

	FlowLogger("login-conversion", "acme").Info("run")

	var rec map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &rec))
	assert.Equal(t, "login-conversion", rec["flow"])
	assert.Equal(t, "acme", rec["tenant_id"])
	assert.Equal(t, "worker", rec["service"])
}

// useDefaultLogger installs l as the slog default for one test and restores
// both the slog default and the standard log package's output afterwards
// (slog.SetDefault redirects the log package too).
func useDefaultLogger(t *testing.T, l *slog.Logger) {
	t.Helper()
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(l)
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
}
