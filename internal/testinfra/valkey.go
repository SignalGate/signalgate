package testinfra

import (
	"context"
	"fmt"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// ValkeyImage is the image every Valkey integration test runs on, and
// compose.yml's; the compose lint in internal/bootstrap keeps the two equal.
const ValkeyImage = "valkey/valkey:8.1-alpine"

// Valkey is a running throwaway Valkey server (no password, no TLS).
type Valkey struct {
	// Addr is the host:port the server listens on.
	Addr string

	container testcontainers.Container
}

// StartValkey boots a fresh Valkey container and waits until it accepts
// connections. The caller must call Terminate.
func StartValkey(ctx context.Context) (*Valkey, error) {
	container, err := testcontainers.Run(ctx,
		ValkeyImage,
		testcontainers.WithExposedPorts("6379/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("Ready to accept connections").
				WithStartupTimeout(60*time.Second),
			wait.ForListeningPort("6379/tcp").
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		if container != nil {
			_ = container.Terminate(context.WithoutCancel(ctx))
		}
		return nil, fmt.Errorf("start valkey container: %w", err)
	}
	addr, err := container.PortEndpoint(ctx, "6379/tcp", "")
	if err != nil {
		_ = container.Terminate(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("valkey container address: %w", err)
	}
	return &Valkey{Addr: addr, container: container}, nil
}

// Terminate stops and removes the container. It is safe on a nil receiver.
func (v *Valkey) Terminate(ctx context.Context) error {
	if v == nil || v.container == nil {
		return nil
	}
	return v.container.Terminate(ctx)
}
