package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

// opsServer is the worker's ops listener (/metrics, /healthz) serving in
// the background. serve's ops listener is one of its three HTTP servers
// instead (openListeners).
type opsServer struct {
	srv  *http.Server
	done chan struct{}
	// err is the listener's error when it stopped on its own; set before
	// done is closed.
	err error
}

// startOps opens the ops listener on addr (through the listen seam, as
// listenerOps) and serves h on it until shutdown. When the server stops on
// its own, onFail is called, so the role stops too.
func startOps(addr string, h http.Handler, onFail func()) (*opsServer, error) {
	ln, err := listen(listenerOps, addr)
	if err != nil {
		return nil, fmt.Errorf("listen (ops): %w", err)
	}
	o := &opsServer{srv: newHTTPServer(h), done: make(chan struct{})}
	go func() {
		defer close(o.done)
		if err := o.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			o.err = fmt.Errorf("%s listener: %w", listenerOps, err)
			slog.Error("http server stopped", slog.String("err", o.err.Error()))
			onFail()
		}
	}()
	slog.Info("server listening", slog.String("listener", listenerOps), slog.String("addr", ln.Addr().String()))
	return o, nil
}

// shutdown stops the ops server within shutdownTimeout and waits for it.
func (o *opsServer) shutdown(ctx context.Context) {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := o.srv.Shutdown(shutdownCtx); err != nil {
		slog.Warn("http shutdown", slog.String("listener", listenerOps), slog.String("err", err.Error()))
	}
	<-o.done
}

// failed returns the listener's error when the server stopped on its own,
// nil otherwise.
func (o *opsServer) failed() error {
	select {
	case <-o.done:
		return o.err
	default:
		return nil
	}
}
