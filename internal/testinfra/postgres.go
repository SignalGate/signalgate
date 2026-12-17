// Package testinfra starts the throwaway services that integration tests run
// against. Its Start functions need a running Docker daemon, and ProbeDocker
// reports whether one answers. It is imported only from tests, normally from
// a package's TestMain.
package testinfra

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// PostgresImage is the image every Postgres integration test runs on, and
// compose.yml's; the compose lint in internal/bootstrap keeps the two equal.
const PostgresImage = "postgres:16-alpine"

// Postgres is a running throwaway Postgres server.
type Postgres struct {
	// DSN addresses the container's default database
	// (postgres://user:pass@host:port/db?sslmode=disable).
	DSN string

	container *tcpostgres.PostgresContainer
}

// StartPostgres boots a fresh Postgres container and waits until it accepts
// connections. The caller must call Terminate.
//
// The data directory and the socket directory live on tmpfs: the cluster is
// thrown away with the container anyway, and a nearly full Docker disk then
// cannot make initdb fail.
func StartPostgres(ctx context.Context) (*Postgres, error) {
	container, err := tcpostgres.Run(ctx,
		PostgresImage,
		tcpostgres.WithDatabase("signalgate_test"),
		tcpostgres.WithUsername("test"),
		tcpostgres.WithPassword("test"),
		testcontainers.WithTmpfs(map[string]string{
			"/var/lib/postgresql/data": "rw",
			"/var/run/postgresql":      "rw",
		}),
		// The entrypoint starts the server twice (once for initdb, then for
		// real), so the ready line must be seen twice; and the port must be
		// mapped and listening before the connection string is read.
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(60*time.Second),
			wait.ForListeningPort("5432/tcp").
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		if container != nil {
			_ = container.Terminate(context.WithoutCancel(ctx))
		}
		return nil, fmt.Errorf("start postgres container: %w", err)
	}
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		_ = container.Terminate(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("postgres container dsn: %w", err)
	}
	return &Postgres{DSN: dsn, container: container}, nil
}

// Terminate stops and removes the container. It is safe on a nil receiver.
func (p *Postgres) Terminate(ctx context.Context) error {
	if p == nil || p.container == nil {
		return nil
	}
	return p.container.Terminate(ctx)
}

var databaseNameRE = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// NewDatabase creates an empty database called name on the server and
// returns a DSN for it, so a test can start from a schema nothing else has
// touched. name must be a plain lower-case identifier.
func (p *Postgres) NewDatabase(ctx context.Context, name string) (string, error) {
	if !databaseNameRE.MatchString(name) {
		return "", fmt.Errorf("invalid database name %q", name)
	}
	conn, err := pgx.Connect(ctx, p.DSN)
	if err != nil {
		return "", fmt.Errorf("connect to postgres: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		return "", fmt.Errorf("create database %s: %w", name, err)
	}
	u, err := url.Parse(p.DSN)
	if err != nil {
		return "", fmt.Errorf("parse dsn: %w", err)
	}
	u.Path = "/" + name
	return u.String(), nil
}
