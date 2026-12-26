package integration

import (
	"testing"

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

// assertReportOutcome сверяет состояние, историю и адресата события после фиксации транзакции.
func assertReportOutcome(t *testing.T, app *testApp, report *ticketv1.CreateRequestResponse, owner, actor uuid.UUID, want string) {
	t.Helper()

	const query = `
		SELECT r.status, r.completed_at IS NOT NULL, r.canceled_at IS NOT NULL,
		       (SELECT count(*) FROM ticket_status_history h
		        WHERE h.ticket_id = r.id AND h.old_status = 'NEW' AND h.new_status = r.status AND h.changed_by = $2::uuid),
		       (SELECT count(*) FROM outbox_events e
		        WHERE e.aggregate_id = r.id AND e.event_type = 'ticket.report_settled'),
		       (SELECT count(*) FROM outbox_events e
		        WHERE e.aggregate_id = r.id AND e.event_type = 'ticket.report_settled'
		          AND e.payload->>'user_id' = $3::text AND e.payload->>'actor_id' = ($2::uuid)::text
		          AND e.payload->>'incident_id' = r.incident_id::text AND e.payload->>'status' = r.status)
		FROM tickets r WHERE r.id = $1::uuid AND r.dispatch_kind = 'REPORT'`

	var got string
	var completed, canceled bool
	var history, events, addressed int
	err := app.db.QueryRow(t.Context(), query, report.GetRequest().GetId(), actor, owner.String()).Scan(
		&got, &completed, &canceled, &history, &events, &addressed,
	)
	if err != nil {
		t.Fatalf("read settled report: %v", err)
	}

	if got != want || completed != (want == "DONE") || canceled != (want == "CANCELED") {
		t.Errorf("report status=%s completed=%t canceled=%t, want only %s", got, completed, canceled, want)
	}
	if history != 1 || events != 1 || addressed != 1 {
		t.Errorf("transition history=%d settlement events=%d for correct recipient=%d, want 1 each", history, events, addressed)
	}
}
