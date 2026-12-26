package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

const migrationLock = 0x77617264 // "ward"

// pool wraps pgxpool so callers borrow a connection for the length of a
// function. They must not borrow a second one inside it.
type pool struct {
	db     *pgxpool.Pool
	perOrg *slots // keeps one organisation from using up all connections; nil = no limit
}

type orgKey struct{} // context key of the organisation a request belongs to

func newPool(ctx context.Context, databaseURL string, size int32) (*pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("invalid database URL") // the parse error may quote the password
	}
	cfg.MaxConns = size
	cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	cfg.ConnConfig.RuntimeParams["application_name"] = "wardori"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "60000"
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "3000" // a waiting request occupies a connection
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &pool{db: db}, nil
}

func (p *pool) conn(ctx context.Context, fn func(*pgx.Conn) error) error {
	if org, ok := ctx.Value(orgKey{}).(int64); ok && p.perOrg != nil {
		release, err := p.perOrg.acquire(ctx, org, 5*time.Second)
		if err != nil {
			return err
		}
		defer release()
	}
	return p.db.AcquireFunc(ctx, func(c *pgxpool.Conn) error { return fn(c.Conn()) })
}

func (p *pool) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	return p.conn(ctx, func(c *pgx.Conn) error { return pgx.BeginFunc(ctx, c, fn) })
}

func (p *pool) readTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return p.conn(ctx, func(c *pgx.Conn) error {
		return pgx.BeginTxFunc(ctx, c, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
	})
}

func (p *pool) exec(ctx context.Context, sql string, args ...any) (n int64, err error) {
	err = p.conn(ctx, func(c *pgx.Conn) error {
		tag, err := c.Exec(ctx, sql, args...)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

func (p *pool) close() { p.db.Close() }

func closeConn(c *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c.Close(ctx)
}

// migrate applies pending migrations. The advisory lock makes concurrent starts safe.
func migrate(ctx context.Context, p *pool) error {
	c, err := pgx.ConnectConfig(ctx, p.db.Config().ConnConfig)
	if err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	defer closeConn(c) // also releases the lock
	if _, err := c.Exec(ctx, "SET statement_timeout = 0; SET lock_timeout = 0"); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(migrationLock)); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"); err != nil {
		return err
	}
	files, err := fs.Glob(migrations, "migrations/*.sql") // sorted
	if err != nil {
		return err
	}
	for _, name := range files {
		sql, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, "INSERT INTO schema_migrations (name) VALUES ($1) ON CONFLICT DO NOTHING", name)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			_, err = tx.Exec(ctx, string(sql))
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
	}
	return nil
}

func isUniqueViolation(err error) bool { return pgCode(err) == "23505" }

func pgCode(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

func isDeadlock(err error) bool { return pgCode(err) == "40P01" }

// isBusy tells whether the database gave up waiting for a lock or on a slow statement.
func isBusy(err error) bool {
	c := pgCode(err)
	return c == "55P03" || c == "40P01" || c == "57014"
}

func isForeignKeyViolation(err error) bool { return pgCode(err) == "23503" }

// querier is satisfied by both a connection and a transaction.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func audit(ctx context.Context, q querier, org int64, actor, action, target, detail string) error {
	_, err := q.Exec(ctx, "INSERT INTO audit (org_id, actor, action, target, detail) VALUES ($1, $2, $3, $4, $5)",
		org, actor, action, target, detail)
	return err
}
