package ticketconsumer

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/segmentio/kafka-go"
)

func TestDecodeTerminalTicket(t *testing.T) {
	id := uuid.New()
	for _, test := range []struct {
		name, kind, payload  string
		wantEvent, wantRoute string
		wantErr              bool
	}{
		{name: "legacy done", kind: "ticket.status_changed", payload: fmt.Sprintf(`{"id":%q,"status":"DONE"}`, id.String()), wantEvent: "ticket.completed", wantRoute: "COMPLETED"},
		{name: "legacy canceled", kind: "ticket.status_changed", payload: fmt.Sprintf(`{"id":%q,"status":"CANCELED"}`, id.String()), wantEvent: "ticket.canceled", wantRoute: "CANCELLED"},
		{name: "current completed", kind: "ticket.completed", payload: fmt.Sprintf(`{"ticket_id":%q}`, id.String()), wantEvent: "ticket.completed", wantRoute: "COMPLETED"},
		{name: "current canceled", kind: "ticket.canceled", payload: fmt.Sprintf(`{"ticket_id":%q}`, id.String()), wantEvent: "ticket.canceled", wantRoute: "CANCELLED"},
		{name: "legacy not terminal", kind: "ticket.status_changed", payload: `{"status":"IN_PROGRESS"}`},
		{name: "unrelated event", kind: "ticket.created", payload: "opaque other schema"},
		{name: "invalid legacy JSON", kind: "ticket.status_changed", payload: "{", wantErr: true},
		{name: "missing terminal ID", kind: "ticket.status_changed", payload: `{"status":"DONE"}`, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := decodeTerminalTicket(test.kind, []byte(test.payload))
			if (err != nil) != test.wantErr {
				t.Fatalf("decodeTerminalTicket() error = %v, wantErr %t", err, test.wantErr)
			}

			if got.eventType != test.wantEvent || got.routeStatus != test.wantRoute {
				t.Fatalf("terminal = %+v, want %s, %s", got, test.wantEvent, test.wantRoute)
			}

			if test.wantEvent != "" && got.ticketID != id {
				t.Fatalf("ticket = %s, want %s", got.ticketID, id)
			}
		})
	}
}

func TestWorkerSkipsNonTerminalLegacyChangeWithoutDatabase(t *testing.T) {
	worker := &Worker{}
	message := kafka.Message{
		Headers: []kafka.Header{
			{Key: "event_id", Value: []byte(uuid.NewString())},
			{Key: "event_type", Value: []byte("ticket.status_changed")},
		},
		Value: []byte(`{"status":"IN_PROGRESS"}`),
	}
	if err := worker.apply(context.Background(), message); err != nil {
		t.Fatal(err)
	}
}
