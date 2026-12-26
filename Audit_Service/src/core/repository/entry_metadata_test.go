package repository

import (
	"testing"
	"time"

	"audit/models"
)

// Снимок карточки содержит дату и автора обращения, а не автора закрытия.
func TestTicketCompletionMetadata(t *testing.T) {
	created := "2026-03-16T10:00:00Z"
	closed := "2026-03-17T14:30:00Z"
	sent := time.Date(2026, 3, 18, 12, 0, 0, 0, time.UTC)
	event := models.Event{
		Type:         "ticket.completed",
		Timestamp:    sent,
		Headers:      map[string]string{"aggregate_type": "ticket"},
		AggregateKey: "ticket-key",
		Payload: map[string]any{
			"id":            "ticket-key",
			"department_id": "unrelated-department",
			"user_id":       "abccde33-bccb-49e1-9e45-923dffeeea45",
			"created_at":    created,
			"updated_at":    closed,
		},
	}

	if actor := eventActor(event); actor != nil {
		t.Fatalf("owner was recorded as actor: %v", actor)
	}

	const dispatcher = "4acbd519-6509-4c28-af17-4ca030d8c747"
	event.Payload["actor_id"] = dispatcher
	if actor := eventActor(event); actor == nil || actor.String() != dispatcher {
		t.Fatalf("missing dispatcher: %v", actor)
	}

	kind, id := eventEntity(event)
	if kind == nil || *kind != "ticket" || id == nil || *id != "ticket-key" {
		t.Fatalf("unexpected entity %v/%v", kind, id)
	}

	if got := eventTime(event).Format(time.RFC3339); got != closed {
		t.Fatalf("event time = %s; want closing time %s", got, closed)
	}

	delete(event.Payload, "updated_at")
	if got := eventTime(event); !got.Equal(sent) {
		t.Fatalf("legacy fallback = %v; want Kafka timestamp %v", got, sent)
	}
}
