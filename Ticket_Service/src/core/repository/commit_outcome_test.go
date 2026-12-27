package repository

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ticket/models"
)

type commitAckDB struct {
	*pgxpool.Pool
	discard, expire bool
	cancel          context.CancelFunc
}

func (db commitAckDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := db.Pool.Begin(ctx)

	if err != nil {
		return nil, err
	}

	return commitAckTx{Tx: tx, db: db}, nil
}

type commitAckTx struct {
	pgx.Tx
	db commitAckDB
}

func (tx commitAckTx) Commit(ctx context.Context) error {
	finish := tx.Tx.Commit

	if tx.db.discard {
		finish = tx.Tx.Rollback
	}

	if err := finish(ctx); err != nil {
		return err
	}

	if tx.db.expire {
		tx.db.cancel()
	}

	return io.ErrUnexpectedEOF
}

func TestCommandWithLostCommitAck(t *testing.T) {
	pool, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	_, err := pool.Exec(t.Context(), "CREATE TABLE commit_effects (command_name text NOT NULL)")

	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name            string
		expire, discard bool
	}{
		{name: "visible on primary"},
		{name: "deadline before readback", expire: true},
		{name: "not yet confirmed", discard: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			db := commitAckDB{Pool: pool, discard: test.discard, expire: test.expire, cancel: cancel}
			writes := 0
			fn := func(ctx context.Context) (any, any, error) {
				writes++
				tx := ctx.Value(commandTxContextKey{}).(pgx.Tx)
				_, err := tx.Exec(ctx, "INSERT INTO commit_effects VALUES ($1)", test.name)

				return "response", nil, err
			}

			_, record, _, err := runIdempotentTx(ctx, db, "actor", "cancel", test.name, "hash", time.Hour, fn)

			if test.expire || test.discard {
				if !errors.Is(err, models.ErrCommitUnconfirmed) || record != nil {
					t.Fatalf("readback = %v, %v; want unconfirmed", record, err)
				}
			} else if err != nil || record == nil || string(record.Response) != `"response"` {
				t.Fatalf("confirmed result = %v, %v", record, err)
			}

			// Только явный повтор клиента с тем же ключом получает право войти в команду.
			result, replay, acquired, err := runIdempotentTx(t.Context(), pool, "actor", "cancel", test.name, "hash", time.Hour, fn)

			if err != nil {
				t.Fatal(err)
			}

			if test.discard {
				if !acquired || result != "response" || writes != 2 {
					t.Fatalf("rolled-back retry: acquired=%t, result=%v, invokes=%d", acquired, result, writes)
				}
			} else if acquired || replay == nil || string(replay.Response) != `"response"` || writes != 1 {
				t.Fatalf("committed replay: acquired=%t, record=%v, invokes=%d", acquired, replay, writes)
			}

			var count int

			if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM commit_effects WHERE command_name = $1", test.name).Scan(&count); err != nil || count != 1 {
				t.Fatalf("durable effects = %d, err=%v; want 1", count, err)
			}

			if _, err := readCompletedCommand(t.Context(), pool, "actor", "cancel", test.name, "other-content"); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("another payload must not recover this response: %v", err)
			}
		})
	}
}

func TestCommitMayHaveSucceeded(t *testing.T) {
	for _, test := range []struct {
		err  error
		want bool
	}{
		{pgx.ErrTxCommitRollback, false},
		{&pgconn.PgError{Code: "23505"}, false},
		{&pgconn.PgError{Code: "40001"}, false},
		{&pgconn.PgError{Code: "40003"}, true},
		{&pgconn.PgError{Code: "08007"}, true},
		{context.Canceled, true},
		{io.ErrUnexpectedEOF, true},
	} {
		if got := commitMayHaveSucceeded(test.err); got != test.want {
			t.Errorf("commitMayHaveSucceeded(%v) = %t, want %t", test.err, got, test.want)
		}
	}
}
