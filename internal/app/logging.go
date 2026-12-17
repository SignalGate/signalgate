package app

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/redis/go-redis/v9"
)

// valkeyLog routes the Valkey client's own log lines through slog at WARN.
// go-redis writes them to stderr in plain text by default, outside
// LOG_FORMAT; its lines carry addresses and errors, never a password.
type valkeyLog struct{}

func (valkeyLog) Printf(ctx context.Context, format string, v ...any) {
	slog.WarnContext(ctx, "valkey client: "+fmt.Sprintf(format, v...))
}

var routeLibraryLogsOnce sync.Once

// routeLibraryLogs sends the logs of the libraries that keep a logger of
// their own through slog's default logger, once per process: the Valkey
// client. (The standard log package is routed by slog.SetDefault, and the
// HTTP servers' error logs by newHTTPServer.)
func routeLibraryLogs() {
	routeLibraryLogsOnce.Do(func() { redis.SetLogger(valkeyLog{}) })
}
