package repository

import (
	"context"
	"testing"

	"notification/models"

	"github.com/google/uuid"
)

// TestWorkReportRecipients не разрешает добавлять жителя к служебному уведомлению.
func TestWorkReportRecipients(t *testing.T) {
	requester := uuid.New()
	for _, name := range []string{"generated", "failed"} {
		event := models.Event{
			Type: "ticket.completion_report." + name + ".v1",
			Payload: map[string]any{
				"requested_by": requester.String(),
				"created_by":   uuid.NewString(),
				"ticket_id":    uuid.NewString(),
			},
		}
		recipients, err := new(Repository).ResolveRecipients(context.Background(), event)
		if err != nil || len(recipients) != 1 || recipients[0] != requester {
			t.Fatalf("%s recipients: %v %v", name, recipients, err)
		}

		delete(event.Payload, "requested_by")
		recipients, err = new(Repository).ResolveRecipients(context.Background(), event)
		if err != nil || len(recipients) != 0 {
			t.Fatalf("legacy %s should not guess a recipient: %v %v", name, recipients, err)
		}
	}
}
