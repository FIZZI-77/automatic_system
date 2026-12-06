//go:build integration

package routingconsumer

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/segmentio/kafka-go"
)

func TestLateRouteDoesNotReopenClosedTicket(t *testing.T) {
	dsn := os.Getenv("BRIGADE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set BRIGADE_TEST_DATABASE_URL to an isolated, migrated PostgreSQL database")
	}
	ctx := t.Context()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	brigadeID, closedTicketID, openTicketID := uuid.New(), uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO brigades(id,department_id,name,status) VALUES($1,$2,'test','AVAILABLE')`,
		brigadeID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO ticket_inbox_events(event_id,event_type,topic,partition_id,message_offset,payload)
		VALUES($1,'ticket.completed','tickets.events.v1',0,0,jsonb_build_object('id',$2::uuid))`,
		uuid.New(), closedTicketID); err != nil {
		t.Fatal(err)
	}

	worker := &Worker{db: db}
	for _, step := range []struct {
		ticket uuid.UUID
		status string
	}{
		{closedTicketID, "AVAILABLE"},
		{openTicketID, "ON_ROUTE"},
	} {
		body, err := json.Marshal(routeEvent{
			ID: uuid.NewString(), TicketID: step.ticket.String(), BrigadeID: brigadeID.String(),
			Status: "ACTIVE", Revision: 1, UpdatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.apply(ctx, kafka.Message{Topic: "routing.events.v1", Value: body, Headers: []kafka.Header{
			{Key: "event_id", Value: []byte(uuid.NewString())},
			{Key: "event_type", Value: []byte("route.status_changed")},
		}}); err != nil {
			t.Fatal(err)
		}
		var actual string
		err = db.QueryRow(ctx, `SELECT status FROM brigades WHERE id=$1`, brigadeID).Scan(&actual)
		if err != nil || actual != step.status {
			t.Fatalf("brigade status = %s (%v), want %s", actual, err, step.status)
		}
	}
}
