package ticketconsumer

import (
	"encoding/json"
	"testing"
)

func TestNormalizedTerminalTicketEventType(t *testing.T) {
	cases := []struct {
		name   string
		source string
		body   string
		want   string
	}{
		{"old completed work", legacyStatusChanged, `{"dispatch_kind":"WORK_PART","status":"DONE"}`, "ticket.completed"},
		{"old canceled incident", legacyStatusChanged, `{"dispatch_kind":"INCIDENT_WORK","status":"CANCELED"}`, "ticket.canceled"},
		{"earlier payload without kind", legacyStatusChanged, `{"status":"DONE"}`, "ticket.completed"},
		{"old nonterminal status", legacyStatusChanged, `{"dispatch_kind":"LEGACY","status":"IN_PROGRESS"}`, legacyStatusChanged},
		{"old canceled public report", legacyStatusChanged, `{"dispatch_kind":"REPORT","status":"CANCELED"}`, legacyStatusChanged},
		{"old completed summary", legacyStatusChanged, `{"dispatch_kind":"SUMMARY","status":"DONE"}`, legacyStatusChanged},
		{"unknown old kind", legacyStatusChanged, `{"dispatch_kind":"FUTURE_KIND","status":"DONE"}`, legacyStatusChanged},
		{"current event untouched", "ticket.completed", `{"status":"DONE"}`, "ticket.completed"},
		{"other events untouched", "ticket.report_settled", `{"status":"DONE"}`, "ticket.report_settled"},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var event ticketEvent
			if err := json.Unmarshal([]byte(tt.body), &event); err != nil {
				t.Fatal(err)
			}

			if got := event.normalizedType(tt.source); got != tt.want {
				t.Errorf("normalized type = %q; want %q", got, tt.want)
			}
		})
	}
}
