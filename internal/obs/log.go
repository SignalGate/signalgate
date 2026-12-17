package obs

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// The log formats of LOG_FORMAT.
const (
	// LogFormatJSON is one JSON object per line (the default).
	LogFormatJSON = "json"
	// LogFormatText is slog's key=value text, for humans.
	LogFormatText = "text"
)

// LogFormats returns the accepted LOG_FORMAT values.
func LogFormats() []string { return []string{LogFormatJSON, LogFormatText} }

// LogLevels returns the accepted LOG_LEVEL values (ParseLevel also takes
// them in any case, and "warning" for warn).
func LogLevels() []string { return []string{"debug", "info", "warn", "error"} }

// ParseLevel reads a LOG_LEVEL value: debug, info, warn (or warning) or
// error, in any case. Anything else is an error.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("unknown log level %q (want one of %s)", s, strings.Join(LogLevels(), ", "))
}

// ValidFormat reports whether s is a LOG_FORMAT value (json or text, in
// any case).
func ValidFormat(s string) bool {
	switch strings.ToLower(s) {
	case LogFormatJSON, LogFormatText:
		return true
	}
	return false
}

// NewLogger returns a slog logger writing to w at the given level, as JSON
// (format json, the default) or as text (format text). Every record carries
// service (the subcommand: serve, worker, migrate) and version. An unknown
// level means info and an unknown format JSON: the configuration refuses
// both before a role starts.
//
// AddSource is enabled only at debug: normal runs do not pay for resolving
// file:line on every line, and LOG_LEVEL=debug adds a `source` field that
// points at the exact emitter without a rebuild.
func NewLogger(w io.Writer, level, format, version, service string) *slog.Logger {
	lvl, _ := ParseLevel(level)
	opts := &slog.HandlerOptions{Level: lvl, AddSource: lvl <= slog.LevelDebug}
	var h slog.Handler
	if strings.EqualFold(format, LogFormatText) {
		h = slog.NewTextHandler(w, opts)
	} else {
		h = slog.NewJSONHandler(w, opts)
	}
	return slog.New(h).With(
		slog.String("service", service),
		slog.String("version", version),
	)
}

// SetupLogger installs NewLogger on stdout as the slog default. Call it
// once from the role's entry point. slog.SetDefault also routes the
// standard library's log package through the same handler, so a library
// that logs with it still writes one record per line in the chosen format.
func SetupLogger(level, format, version, service string) {
	slog.SetDefault(NewLogger(os.Stdout, level, format, version, service))
}

// FlowLogger returns a slog.Logger pre-tagged with the flow name and tenant.
// Used at the top of every mining run so child events inherit the dimensions
// you filter by.
func FlowLogger(flow, tenant string) *slog.Logger {
	return slog.Default().With(
		slog.String("flow", flow),
		slog.String("tenant_id", tenant),
	)
}
