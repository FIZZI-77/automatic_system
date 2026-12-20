//go:build integration

package repository

import (
	"analytics/models"
	"context"
	"math"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
)

func TestDepartmentPerformanceInClickHouse(t *testing.T) {
	address := os.Getenv("CLICKHOUSE_TEST_ADDR")

	if address == "" {
		t.Skip("CLICKHOUSE_TEST_ADDR is not set")
	}

	ctx := context.Background()
	db, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{address},
		Auth: clickhouse.Auth{Database: "analytics", Username: "analytics", Password: os.Getenv("CLICKHOUSE_TEST_PASSWORD")},
	})

	if err != nil {
		t.Fatalf("clickhouse.Open: %v", err)
	}

	t.Cleanup(func() { _ = db.Close() })
	repo := NewAnalyticsRepoStruct(db)
	departmentID := uuid.NewString()
	otherDepartmentID := uuid.NewString()
	ticketID := uuid.NewString()
	openTicketID := uuid.NewString()
	otherTicketID := uuid.NewString()
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)

	events := []models.Event{
		analyticsEvent(ticketID, "ticket.created", start, map[string]any{"ticket_id": ticketID, "department_id": departmentID, "status": "NEW", "ticket_type": "INCIDENT", "dispatch_kind": "INCIDENT_WORK", "dispatch_required": true}),
		analyticsEvent(ticketID, "ticket.assigned", start.Add(time.Minute), map[string]any{"ticket_id": ticketID, "department_id": departmentID, "status": "ASSIGNED"}),
		analyticsEvent(ticketID, "ticket.completed", start.Add(10*time.Minute), map[string]any{"ticket_id": ticketID, "department_id": departmentID, "status": "DONE"}),
		analyticsEvent(ticketID, "ticket.feedback_submitted", start.Add(11*time.Minute), map[string]any{"ticket_id": ticketID, "department_id": departmentID, "rating": 4, "problem_resolved": false}),
		analyticsEvent(openTicketID, "ticket.created", start.Add(2*time.Minute), map[string]any{"ticket_id": openTicketID, "department_id": departmentID, "status": "NEW", "ticket_type": "REQUEST", "dispatch_kind": "REPORT", "dispatch_required": false}),
		// A linked report can be rated after its incident closes with no independent work-completion event.
		analyticsEvent(openTicketID, "ticket.feedback_submitted", start.Add(12*time.Minute), map[string]any{"ticket_id": openTicketID, "department_id": departmentID, "rating": 2, "problem_resolved": false}),
		analyticsEvent(otherTicketID, "ticket.created", start.Add(3*time.Minute), map[string]any{"ticket_id": otherTicketID, "department_id": otherDepartmentID, "status": "NEW", "ticket_type": "INCIDENT"}),
		{ID: uuid.NewString(), Type: "sla.RESPONSE_RECORDED", Topic: "sla.events.v1", Timestamp: start.Add(time.Minute), Version: 1, ProjectionEligible: true, Payload: map[string]any{
			"ticket_id": ticketID, "response_deadline": start.Add(2 * time.Minute).Format(time.RFC3339Nano),
			"responded_at": start.Add(time.Minute).Format(time.RFC3339Nano), "response_breached": false,
		}},
		{ID: uuid.NewString(), Type: "sla.COMPLETED", Topic: "sla.events.v1", Timestamp: start.Add(10 * time.Minute), Version: 1, ProjectionEligible: true, Payload: map[string]any{
			"ticket_id": ticketID, "resolution_deadline": start.Add(8 * time.Minute).Format(time.RFC3339Nano),
			"completed_at": start.Add(10 * time.Minute).Format(time.RFC3339Nano), "resolution_breached": true,
		}},
	}

	for _, event := range events {

		if err = repo.Store(ctx, event); err != nil {
			t.Fatalf("Store(%s): %v", event.Type, err)
		}

	}

	from, to := start.Add(-time.Minute), start.Add(4*time.Minute)
	report, err := repo.DepartmentPerformance(ctx, models.Filter{From: &from, To: &to})

	if err != nil {
		t.Fatalf("DepartmentPerformance: %v", err)
	}

	if len(report.Departments) != 2 || report.Organization.Created != 3 || report.Organization.Completed != 1 {
		t.Fatalf("unexpected organization report: %+v", report)
	}

	var department models.DepartmentPerformance
	for _, item := range report.Departments {

		if item.DepartmentID == departmentID {
			department = item
		}

	}

	if department.Created != 2 || department.FeedbackCount != 2 || department.AverageRating != 3 || department.FeedbackResponseRate != 100 || report.Organization.FeedbackResponseRate != 100 || department.ResolvedFeedbackRate != 0 {
		t.Fatalf("unexpected feedback metrics: %+v", department)
	}

	if department.ResponseSampleCount != 1 || department.ResolutionSampleCount != 1 {
		t.Fatalf("unexpected duration samples: %+v", department)
	}

	if department.ResponseSLASampleCount != 1 || department.ResponseSLABreaches != 0 || department.ResolutionSLABreaches != 1 {
		t.Fatalf("unexpected SLA counts: %+v", department)
	}

	query, err := os.ReadFile("../../../tools/business-volume.sql")
	if err != nil {
		t.Fatal(err)
	}
	params := clickhouse.Parameters{"from_utc": from.UTC().Format(time.RFC3339Nano), "to_utc": to.UTC().Format(time.RFC3339Nano)}
	rows, err := db.Query(clickhouse.Context(ctx, clickhouse.WithParameters(params)), string(query))
	if err != nil {
		t.Fatalf("business-volume query: %v", err)
	}
	defer rows.Close()
	wantVolume := map[string][5]uint64{
		departmentID: {2, 1, 1, 1, 0}, otherDepartmentID: {1, 0, 1, 0, 1},
	}
	for rows.Next() {
		var d string
		var counts [5]uint64
		if err := rows.Scan(&d, &counts[0], &counts[1], &counts[2], &counts[3], &counts[4]); err != nil {
			t.Fatal(err)
		}
		if want, ok := wantVolume[d]; ok {
			if counts != want {
				t.Errorf("business volume for %s = %v, want %v", d, counts, want)
			}
			delete(wantVolume, d)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(wantVolume) != 0 {
		t.Fatalf("business volume missing departments: %v", wantVolume)
	}

	if math.Abs(department.AverageResponseSLADeviationSeconds+60) > 1 || math.Abs(department.AverageResolutionSLADeviationSeconds-120) > 1 {
		t.Fatalf("unexpected SLA deviations: %+v", department)
	}

}
