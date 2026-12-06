//go:build integration

package outboxrelay

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
)

func TestDeadEventCanBeReplayedWithoutReordering(t *testing.T) {
	dsn := os.Getenv("OUTBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set OUTBOX_TEST_DATABASE_URL for the outbox recovery test")
	}
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "ticket_outbox_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	db, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	for _, name := range []string{"20250331113769_create_outbox_events_table.sql", "20261206000100_outbox_dead_events.sql"} {
		data, err := os.ReadFile("../../../scheme/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0]); err != nil {
			t.Fatal(err)
		}
	}

	first, next, ticket := uuid.New(), uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `
		INSERT INTO outbox_events (id,aggregate_type,aggregate_id,event_type,payload,status,attempts,created_at,locked_at)
		VALUES ($1,'ticket',$3,'ticket.created','{}','PROCESSING',1,now()-interval '10 minutes',now()-interval '10 minutes'),
		       ($2,'ticket',$3,'ticket.assigned','{}','PENDING',0,now(),NULL)`, first, next, ticket); err != nil {
		t.Fatal(err)
	}
	worker, err := New(db, Config{Brokers: []string{"127.0.0.1:9092"}, Topic: "test", MaxAttempts: 1}, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := worker.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := worker.inspectQueue(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := db.QueryRow(ctx, "SELECT status FROM outbox_events WHERE id=$1", first).Scan(&state); err != nil || state != "DEAD" {
		t.Fatalf("exhausted row: got %s, %v, want DEAD", state, err)
	}
	if _, err := worker.claim(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("claim while earlier event is DEAD: got %v, want no rows", err)
	}
	if _, err := db.Exec(ctx, "UPDATE outbox_events SET status='PENDING',attempts=0,next_attempt_at=now() WHERE id=$1 AND status='DEAD'", first); err != nil {
		t.Fatal(err)
	}
	replayed, err := worker.claim(ctx)
	if err != nil || replayed.ID != first {
		t.Fatalf("replayed event = %v, %v, want %s", replayed.ID, err, first)
	}
	if err := worker.markSent(ctx, replayed); err != nil {
		t.Fatal(err)
	}
	pending, err := worker.claim(ctx)
	if err != nil || pending.ID != next {
		t.Fatalf("next event = %v, %v, want %s", pending.ID, err, next)
	}
}
