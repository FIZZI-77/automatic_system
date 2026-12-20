package criticalticket

import (
	"strings"
	"testing"
)

func TestDescriptionReportsInspectionPriorityNotOdds(t *testing.T) {
	t.Parallel()
	got := description(criticalRiskPayload{
		AssetID: "lamp-42",
		Prediction: prediction{
			Score: 82.4, Probability: 77.6,
			Action: "inspect now", Factors: []string{"inspection is overdue"},
		},
	})
	for _, want := range []string{"lamp-42", "82.4/100", "inspect now", "inspection is overdue"} {
		if !strings.Contains(got, want) {
			t.Errorf("description() = %q, want %q", got, want)
		}
	}
	if strings.Contains(got, "%") || strings.Contains(got, "77.6") {
		t.Errorf("description() = %q, want no failure-probability estimate", got)
	}
}
