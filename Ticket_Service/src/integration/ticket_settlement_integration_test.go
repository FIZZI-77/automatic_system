package integration

import (
	"testing"
	"time"

	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestTicketGRPCIntegration_CancelIncidentSettlesOnlyOpenReports проверяет, что
// отмена инцидента уведомляет авторов открытых сообщений, но не переоткрывает отозванные.
func TestTicketGRPCIntegration_CancelIncidentSettlesOnlyOpenReports(t *testing.T) {
	app := newGRPCTestApp(t)
	defer app.cleanup()

	category := createIntegrationCategory(t, app.app)
	department, dispatcher := uuid.New(), uuid.New()
	withdrawingOwner, waitingOwner := uuid.New(), uuid.New()
	withdrawn := createResidentReport(t, app.client, withdrawingOwner, department, category.ID.String())
	waiting := createResidentReport(t, app.client, waitingOwner, department, category.ID.String())
	if !waiting.GetDuplicateMatched() || waiting.GetIncident().GetId() != withdrawn.GetIncident().GetId() {
		t.Fatal("expected both residents to report the same incident")
	}

	_, err := app.client.CancelTicket(actorContext(waitingOwner), &ticketv1.CancelTicketRequest{
		TicketId: withdrawn.GetRequest().GetId(), CanceledBy: waitingOwner.String(), Reason: "Foreign report",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("withdrawing another resident's report: %v, want PermissionDenied", err)
	}

	_, err = app.client.CancelTicket(actorContext(withdrawingOwner), &ticketv1.CancelTicketRequest{
		TicketId: withdrawn.GetRequest().GetId(), CanceledBy: withdrawingOwner.String(), Reason: "Withdrawn by author",
	})
	if err != nil {
		t.Fatalf("withdraw own report: %v", err)
	}

	dispatcherCtx := metadata.AppendToOutgoingContext(
		actorContext(dispatcher, "dispatcher"), "x-actor-department-id", department.String(),
	)
	_, err = app.client.CancelTicket(dispatcherCtx, &ticketv1.CancelTicketRequest{
		TicketId: waiting.GetIncident().GetId(), CanceledBy: dispatcher.String(), Reason: "Incident ruled out on inspection",
	})
	if err != nil {
		t.Fatalf("cancel incident: %v", err)
	}

	assertReportOutcome(t, app.app, waiting, waitingOwner, dispatcher, "CANCELED")

	// Проверяем отдельно: у отозванного сообщения сохранился исходный автор отмены,
	// а отдельного уведомления об исходе инцидента для него не появилось.
	const withdrawnState = `
		SELECT
		    (SELECT count(*) FROM ticket_status_history WHERE ticket_id = $1 AND new_status = 'CANCELED'),
		    (SELECT count(*) FROM ticket_status_history WHERE ticket_id = $1 AND new_status = 'CANCELED' AND changed_by = $2),
		    (SELECT count(*) FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'ticket.report_settled')`

	var cancellations, byResident, settledEvents int
	err = app.app.db.QueryRow(t.Context(), withdrawnState, withdrawn.GetRequest().GetId(), withdrawingOwner).Scan(
		&cancellations, &byResident, &settledEvents,
	)
	if err != nil {
		t.Fatalf("read withdrawn report history: %v", err)
	}
	if cancellations != 1 || byResident != 1 || settledEvents != 0 {
		t.Fatalf("withdrawn report: cancellations=%d by owner=%d settled events=%d; want 1, 1, 0", cancellations, byResident, settledEvents)
	}
}

// createResidentReport отправляет наблюдение от самого жителя через публичный контракт.
func createResidentReport(t *testing.T, client ticketv1.TicketServiceClient, owner, department uuid.UUID, category string) *ticketv1.CreateRequestResponse {
	t.Helper()

	res, err := client.CreateRequest(actorContext(owner), &ticketv1.CreateRequestRequest{
		DepartmentId: department.String(),
		CategoryId:   category,
		UserId:       owner.String(),
		Title:        "Resident observation",
		Description:  "Resident reports an issue at the same address",
		Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
		Address:      "Moscow, First street 1",
		Latitude:     55.751244,
		Longitude:    37.618423,
	})
	if err != nil {
		t.Fatalf("create resident report: %v", err)
	}

	return res
}

// assertReportOutcome сверяет состояние, единое время перехода и адресата события после коммита.
func assertReportOutcome(t *testing.T, app *testApp, report *ticketv1.CreateRequestResponse, owner, actor uuid.UUID, want string) {
	t.Helper()

	ctx := t.Context()
	requestID := report.GetRequest().GetId()
	incidentID := report.GetIncident().GetId()

	const reportQuery = `
		SELECT status, updated_at, completed_at, canceled_at
		FROM tickets
		WHERE id = $1::uuid AND dispatch_kind = 'REPORT'`

	var got string
	var settledAt, incidentAt time.Time
	var completedAt, canceledAt *time.Time

	err := app.db.QueryRow(ctx, reportQuery, requestID).Scan(&got, &settledAt, &completedAt, &canceledAt)

	if err != nil {
		t.Fatalf("read settled report: %v", err)
	}

	if got != want || (completedAt != nil) != (want == "DONE") || (canceledAt != nil) != (want == "CANCELED") {
		t.Errorf("report status=%s completed=%v canceled=%v, want only %s", got, completedAt, canceledAt, want)
	}

	if (completedAt != nil && !completedAt.Equal(settledAt)) || (canceledAt != nil && !canceledAt.Equal(settledAt)) {
		t.Errorf("report completed=%v canceled=%v, want settlement time %v", completedAt, canceledAt, settledAt)
	}

	if err := app.db.QueryRow(ctx, "SELECT updated_at FROM tickets WHERE id = $1::uuid", incidentID).Scan(&incidentAt); err != nil {
		t.Fatalf("read incident settlement time: %v", err)
	}

	if !incidentAt.Equal(settledAt) {
		t.Errorf("report settlement time = %v, want incident time %v", settledAt, incidentAt)
	}

	const historyQuery = `
		SELECT count(*), count(*) FILTER (WHERE created_at = $4::timestamp)
		FROM ticket_status_history
		WHERE ticket_id = $1::uuid AND old_status = 'NEW' AND new_status = $2 AND changed_by = $3`
	var history, timedHistory int

	if err := app.db.QueryRow(ctx, historyQuery, requestID, want, actor, settledAt).Scan(&history, &timedHistory); err != nil {
		t.Fatalf("read settlement status history: %v", err)
	}

	const eventQuery = `
		SELECT count(*), count(*) FILTER (
			WHERE payload->>'user_id' = $2 AND payload->>'actor_id' = $3
			  AND payload->>'incident_id' = $4 AND payload->>'status' = $5
			  AND created_at = $6::timestamp AND (payload->>'occurred_at')::timestamptz::timestamp = created_at
		)
		FROM outbox_events
		WHERE aggregate_id = $1::uuid AND event_type = 'ticket.report_settled'`
	var events, addressed int

	if err := app.db.QueryRow(ctx, eventQuery, requestID, owner.String(), actor.String(), incidentID, want, settledAt).Scan(&events, &addressed); err != nil {
		t.Fatalf("read settlement outbox: %v", err)
	}

	if history != 1 || timedHistory != 1 || events != 1 || addressed != 1 {
		t.Errorf("history=%d with settlement time=%d, events=%d addressed with settlement time=%d; want 1 each", history, timedHistory, events, addressed)
	}
}
