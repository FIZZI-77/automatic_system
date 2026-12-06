//go:build integration

package ticketconsumer

import (
	"fmt"
	"os"
	"testing"

	"brigade/models"
	"brigade/src/core/repository"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/segmentio/kafka-go"
)

func TestTerminalTicketReleasesOnlyItsReservation(t *testing.T) {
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

	brigadeID, operationID, ticketID := uuid.New(), uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO brigades(id,department_id,name,status) VALUES($1,$2,'test','AVAILABLE')`,
		brigadeID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	repo := repository.NewBrigadeRepo(db, db)
	reserve := func(operation, ticket uuid.UUID) {
		t.Helper()
		if _, err := repo.SetBrigadeStatus(ctx, &models.SetBrigadeStatusInput{
			BrigadeID: brigadeID, Status: models.BrigadeStatusBusy,
			DispatchOperationID: &operation, DispatchTicketID: &ticket,
		}); err != nil {
			t.Fatal(err)
		}
	}
	reserve(operationID, ticketID)
	worker := &Worker{db: db}
	complete := func(ticket uuid.UUID) {
		t.Helper()
		if err := worker.apply(ctx, kafka.Message{
			Topic: "tickets.events.v1",
			Headers: []kafka.Header{
				{Key: "event_id", Value: []byte(uuid.NewString())},
				{Key: "event_type", Value: []byte("ticket.completed")},
			},
			Value: []byte(fmt.Sprintf(`{"id":%q,"brigade_id":%q}`, ticket, brigadeID)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertState := func(wantStatus, wantOwner string) {
		t.Helper()
		var status, owner string
		err := db.QueryRow(ctx, `SELECT status,COALESCE(dispatch_operation_id::text,'') FROM brigades WHERE id=$1`,
			brigadeID).Scan(&status, &owner)
		if err != nil || status != wantStatus || owner != wantOwner {
			t.Fatalf("brigade = %s/%s (%v), want %s/%s", status, owner, err, wantStatus, wantOwner)
		}
	}

	complete(uuid.New())
	assertState("BUSY", operationID.String())
	complete(ticketID)
	assertState("AVAILABLE", "")

	nextOperationID, nextTicketID := uuid.New(), uuid.New()
	reserve(nextOperationID, nextTicketID)
	complete(ticketID)
	assertState("BUSY", nextOperationID.String())
}
