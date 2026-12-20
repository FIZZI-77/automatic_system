package analyticsclient

import (
	"testing"

	analyticsv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/analytics/v1"
)

// TestBreakdownRemainder проверяет, что не вошедшие в топ заявки не теряются.
func TestBreakdownRemainder(t *testing.T) {
	response := &analyticsv1.ListTicketBreakdownResponse{
		Items: []*analyticsv1.TicketBreakdown{{Key: "department", Count: 3, Percent: 75}},
		Total: 4,
	}
	rows := breakdownRows(response)
	if len(rows) != 3 || rows[2][1] != "1" || rows[2][2] != "25.00%" {
		t.Fatalf("incomplete breakdown: %v", rows)
	}

	response.Total = 3
	if rows := breakdownRows(response); len(rows) != 2 {
		t.Fatalf("empty remainder must not be added: %v", rows)
	}
}
