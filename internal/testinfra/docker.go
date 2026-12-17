package testinfra

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// NoDockerReason is the skip reason of every test that needs a container
// on a host where ProbeDocker finds no Docker daemon.
const NoDockerReason = "needs Docker, which is not reachable on this host"

// dockerProbeTimeout bounds ProbeDocker. A daemon that is up answers in
// milliseconds.
const dockerProbeTimeout = 30 * time.Second

var dockerProbe struct {
	once sync.Once
	err  error
}

// ProbeDocker reports whether a Docker daemon answers where the Start
// functions look for one: nil when it does, else why not. It asks
// testcontainers for its Docker client, which resolves the Docker host
// (DOCKER_HOST, the default socket and the other places testcontainers
// looks) and keeps only a host whose daemon answers an info request.
// testcontainers caches that host for the process, so the Start functions
// then use the host the probe found. The probe runs once per process,
// within dockerProbeTimeout, and closes its client.
func ProbeDocker() error {
	dockerProbe.once.Do(func() { dockerProbe.err = probeDocker() })
	return dockerProbe.err
}

func probeDocker() (err error) {
	// testcontainers panics on some failures to reach the daemon; its own
	// health check recovers from that too.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("reach docker: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
	defer cancel()
	cli, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		return fmt.Errorf("reach docker: %w", err)
	}
	_ = cli.Close()
	return nil
}

// SkipWithoutDocker skips t with NoDockerReason when ProbeDocker finds no
// Docker daemon.
func SkipWithoutDocker(t testing.TB) {
	t.Helper()
	if ProbeDocker() != nil {
		t.Skip(NoDockerReason)
	}
}
