package reportconsumer

import (
	"encoding/json"
	"testing"
)

func TestCompletionFailureCodeCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		terminal      bool
	}{
		{"legacy", `{"error":"please retry"}`, false},
		{"unknown", `{"error":"please retry","failure_code":"UNKNOWN"}`, false},
		{"budget", `{"error":"photo budget exceeded","failure_code":"COMPLETION_BUDGET_EXCEEDED"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result resultEvent

			if err := json.Unmarshal([]byte(tc.payload), &result); err != nil {
				t.Fatal(err)
			}

			if got := result.isTerminalBudgetFailure(); got != tc.terminal {
				t.Fatalf("terminal=%v, want %v", got, tc.terminal)
			}
		})
	}
}
