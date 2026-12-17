package testinfra

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/SignalGate/signalgate/internal/migrate"
	chschema "github.com/SignalGate/signalgate/migrations/clickhouse"
)

// ClickHouseImage is the image every ClickHouse integration test runs on,
// and compose.yml's default (CH_IMAGE overrides it there); the compose lint
// in internal/bootstrap keeps the two equal.
const ClickHouseImage = "clickhouse/clickhouse-server:25.8"

// ClickHouse is a running throwaway ClickHouse server.
type ClickHouse struct {
	// Host and Port address the native protocol (9000 in the container).
	Host string
	Port string
	// User and Password authenticate every connection.
	User     string
	Password string

	container testcontainers.Container
}

// StartClickHouse boots a fresh ClickHouse container and waits until it
// answers on both the HTTP and the native port. The data directory lives on
// tmpfs. The caller must call Terminate.
func StartClickHouse(ctx context.Context) (*ClickHouse, error) {
	const user, password = "test", "test"
	container, err := testcontainers.Run(ctx,
		ClickHouseImage,
		testcontainers.WithExposedPorts("9000/tcp", "8123/tcp"),
		testcontainers.WithEnv(map[string]string{
			"CLICKHOUSE_USER":     user,
			"CLICKHOUSE_PASSWORD": password,
		}),
		testcontainers.WithTmpfs(map[string]string{"/var/lib/clickhouse": "rw"}),
		testcontainers.WithWaitStrategy(
			wait.ForHTTP("/ping").WithPort("8123/tcp").
				WithStartupTimeout(120*time.Second),
			wait.ForListeningPort("9000/tcp").
				WithStartupTimeout(120*time.Second),
		),
	)
	if err != nil {
		if container != nil {
			_ = container.Terminate(context.WithoutCancel(ctx))
		}
		return nil, fmt.Errorf("start clickhouse container: %w", err)
	}
	endpoint, err := container.PortEndpoint(ctx, "9000/tcp", "")
	if err != nil {
		_ = container.Terminate(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("clickhouse container address: %w", err)
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		_ = container.Terminate(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("clickhouse container address %q: %w", endpoint, err)
	}
	return &ClickHouse{Host: host, Port: port, User: user, Password: password, container: container}, nil
}

// Open returns a native-protocol connection to the server (database
// default). The caller closes it.
func (c *ClickHouse) Open(ctx context.Context) (driver.Conn, error) {
	return c.OpenDatabase(ctx, "")
}

// OpenDatabase returns a native-protocol connection whose current database
// is database ("" = default). The caller closes it.
func (c *ClickHouse) OpenDatabase(ctx context.Context, database string) (driver.Conn, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{net.JoinHostPort(c.Host, c.Port)},
		Auth: clickhouse.Auth{Database: database, Username: c.User, Password: c.Password},
	})
	if err != nil {
		return nil, fmt.Errorf("open clickhouse: %w", err)
	}
	if err := conn.Ping(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping clickhouse: %w", err)
	}
	return conn, nil
}

// Target addresses database on this server, for internal/migrate.
func (c *ClickHouse) Target(database string) migrate.ClickHouse {
	return migrate.ClickHouse{
		Addr:     net.JoinHostPort(c.Host, c.Port),
		Database: database,
		User:     c.User,
		Password: c.Password,
	}
}

// Migrate applies the embedded schema (migrations/clickhouse) to database
// the way signalgate migrate does (golang-migrate, the version recorded in
// its schema_migrations table), creating the database when it is missing.
func (c *ClickHouse) Migrate(ctx context.Context, database string) error {
	if _, err := migrate.ApplyClickHouse(ctx, c.Target(database), chschema.FS); err != nil {
		return fmt.Errorf("migrate clickhouse database %s: %w", database, err)
	}
	return nil
}

// ApplySchema runs every statement of the file name in fsys, in order, in
// database (created when missing), with a plain connection: the way an
// operator applies the shipped DDL by hand. It records no version. The
// ClickHouse native protocol takes one statement per call, so the file is
// split with SplitStatements.
func (c *ClickHouse) ApplySchema(ctx context.Context, database string, fsys fs.FS, name string) error {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	admin, err := c.Open(ctx)
	if err != nil {
		return err
	}
	err = admin.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+database)
	_ = admin.Close()
	if err != nil {
		return fmt.Errorf("create database %s: %w", database, err)
	}
	conn, err := c.OpenDatabase(ctx, database)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	for i, stmt := range SplitStatements(string(raw)) {
		if err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("%s statement %d: %w", name, i+1, err)
		}
	}
	return nil
}

// SplitStatements splits a schema file into its statements: full-line `--`
// comments and blank lines are dropped, and a statement ends at a line that
// ends with `;`. The schema files keep every `;` at a line end and use no
// `;` inside literals, which this relies on.
func SplitStatements(sql string) []string {
	var stmts []string
	var cur []string
	for _, line := range strings.Split(sql, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		cur = append(cur, line)
		if strings.HasSuffix(trimmed, ";") {
			stmt := strings.TrimSuffix(strings.TrimSpace(strings.Join(cur, "\n")), ";")
			stmts = append(stmts, stmt)
			cur = nil
		}
	}
	if rest := strings.TrimSpace(strings.Join(cur, "\n")); rest != "" {
		stmts = append(stmts, rest)
	}
	return stmts
}

// Terminate stops and removes the container. It is safe on a nil receiver.
func (c *ClickHouse) Terminate(ctx context.Context) error {
	if c == nil || c.container == nil {
		return nil
	}
	return c.container.Terminate(ctx)
}
