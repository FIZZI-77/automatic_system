package integration

import (
	"context"
	"net"
	"testing"

	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"ticket/pkg"
	"ticket/src/core/handler"
)

const bufSize = 1024 * 1024

type grpcTestApp struct {
	app        *testApp
	client     ticketv1.TicketServiceClient
	grpcServer *grpc.Server
	conn       *grpc.ClientConn
}

func newGRPCTestApp(t *testing.T) *grpcTestApp {
	t.Helper()

	app := newTestApp(t)

	listener := bufconn.Listen(bufSize)
	grpcServer := grpc.NewServer(grpc.UnaryInterceptor(pkg.IdempotencyKeyUnaryServerInterceptor))
	ticketHandler := handler.NewTicketHandler(app.service, zap.NewNop())

	ticketv1.RegisterTicketServiceServer(grpcServer, ticketHandler)

	go func() {
		_ = grpcServer.Serve(listener)
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, s string) (net.Conn, error) {
			return listener.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)

	if err != nil {
		grpcServer.Stop()
		app.cleanup()
		t.Fatalf("failed to dial bufnet: %v", err)
	}

	return &grpcTestApp{
		app:        app,
		client:     ticketv1.NewTicketServiceClient(conn),
		grpcServer: grpcServer,
		conn:       conn,
	}
}

func (g *grpcTestApp) cleanup() {
	_ = g.conn.Close()
	g.grpcServer.Stop()
	g.app.cleanup()
}

func actorContext(userID uuid.UUID, roles ...string) context.Context {
	return metadata.AppendToOutgoingContext(
		context.Background(),
		"x-actor-user-id", userID.String(),
		"x-actor-roles", joinRoles(roles),
	)
}

func joinRoles(roles []string) string {

	if len(roles) == 0 {
		return ""
	}

	result := roles[0]
	for _, role := range roles[1:] {
		result += "," + role
	}

	return result
}

func TestTicketGRPCIntegration_TicketLifecycle(t *testing.T) {
	grpcApp := newGRPCTestApp(t)
	defer grpcApp.cleanup()

	adminID := uuid.New()
	userID := uuid.New()
	departmentID := uuid.New()

	adminCtx := actorContext(adminID, "admin")
	userCtx := actorContext(userID)

	categoryResp, err := grpcApp.client.CreateCategory(adminCtx, &ticketv1.CreateCategoryRequest{
		Code:        uniqueCode("grpc-category"),
		Name:        "gRPC category",
		Description: "Created by gRPC integration test",
	})

	if err != nil {
		t.Fatalf("grpc create category failed: %v", err)
	}

	ticketResp, err := grpcApp.client.CreateTicket(userCtx, &ticketv1.CreateTicketRequest{
		DepartmentId: departmentID.String(),
		CategoryId:   categoryResp.GetCategory().GetId(),
		UserId:       userID.String(),
		Title:        "gRPC ticket",
		Description:  "Created by gRPC integration test",
		Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
		Address:      "gRPC street 1",
		Latitude:     float64Ptr(55.751244),
		Longitude:    float64Ptr(37.618423),
	})

	if err != nil {
		t.Fatalf("grpc create ticket failed: %v", err)
	}

	if ticketResp.GetTicket().GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_NEW {
		t.Fatalf("expected NEW status, got %s", ticketResp.GetTicket().GetStatus())
	}

	getResp, err := grpcApp.client.GetTicket(userCtx, &ticketv1.GetTicketRequest{
		TicketId: ticketResp.GetTicket().GetId(),
	})

	if err != nil {
		t.Fatalf("grpc get own ticket failed: %v", err)
	}

	if getResp.GetTicket().GetId() != ticketResp.GetTicket().GetId() {
		t.Fatalf("expected ticket id %s, got %s", ticketResp.GetTicket().GetId(), getResp.GetTicket().GetId())
	}

	brigadeID := uuid.New()
	assignResp, err := grpcApp.client.AssignBrigade(adminCtx, &ticketv1.AssignBrigadeRequest{
		TicketId:   ticketResp.GetTicket().GetId(),
		BrigadeId:  brigadeID.String(),
		AssignedBy: adminID.String(),
		Comment:    "Assigned by gRPC integration test",
	})

	if err != nil {
		t.Fatalf("grpc assign brigade failed: %v", err)
	}

	if assignResp.GetTicket().GetBrigadeId() != brigadeID.String() {
		t.Fatalf("expected brigade id %s, got %s", brigadeID, assignResp.GetTicket().GetBrigadeId())
	}

	statusResp, err := grpcApp.client.ChangeTicketStatus(adminCtx, &ticketv1.ChangeTicketStatusRequest{
		TicketId:  ticketResp.GetTicket().GetId(),
		NewStatus: ticketv1.TicketStatus_TICKET_STATUS_IN_PROGRESS,
		ChangedBy: adminID.String(),
		Comment:   "Work started by gRPC integration test",
	})

	if err != nil {
		t.Fatalf("grpc change status failed: %v", err)
	}

	if statusResp.GetTicket().GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_IN_PROGRESS {
		t.Fatalf("expected IN_PROGRESS status, got %s", statusResp.GetTicket().GetStatus())
	}

	completeResp, err := grpcApp.client.CompleteTicket(adminCtx, &ticketv1.CompleteTicketRequest{
		TicketId:    ticketResp.GetTicket().GetId(),
		CompletedBy: adminID.String(),
		Comment:     "Completed by gRPC integration test",
	})

	if err != nil {
		t.Fatalf("grpc complete ticket failed: %v", err)
	}

	if completeResp.GetTicket().GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_DONE {
		t.Fatalf("expected DONE status, got %s", completeResp.GetTicket().GetStatus())
	}

	feedbackResp, err := grpcApp.client.SubmitTicketFeedback(userCtx, &ticketv1.SubmitTicketFeedbackRequest{
		TicketId: ticketResp.GetTicket().GetId(), Rating: 5, ProblemResolved: true,
	})

	if err != nil || feedbackResp.GetFeedback().GetRating() != 5 {
		t.Fatalf("grpc submit feedback failed: %v, %+v", err, feedbackResp)
	}

	feedbackGet, err := grpcApp.client.GetTicketFeedback(userCtx, &ticketv1.GetTicketFeedbackRequest{
		TicketId: ticketResp.GetTicket().GetId(),
	})

	if err != nil || feedbackGet.GetFeedback().GetUserId() != userID.String() {
		t.Fatalf("grpc get feedback failed: %v, %+v", err, feedbackGet)
	}

	_, err = grpcApp.client.SubmitTicketFeedback(adminCtx, &ticketv1.SubmitTicketFeedbackRequest{
		TicketId: ticketResp.GetTicket().GetId(), Rating: 1,
	})

	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected owner-only feedback, got %v", err)
	}

	historyResp, err := grpcApp.client.GetTicketStatusHistory(userCtx, &ticketv1.GetTicketStatusHistoryRequest{
		TicketId: ticketResp.GetTicket().GetId(),
		Limit:    20,
	})

	if err != nil {
		t.Fatalf("grpc get status history failed: %v", err)
	}

	if historyResp.GetTotal() < 3 {
		t.Fatalf("expected at least 3 history records, got %d", historyResp.GetTotal())
	}

}

func TestTicketGRPCIntegration_UpdateCategoryExplicitFalse(t *testing.T) {
	grpcApp := newGRPCTestApp(t)
	defer grpcApp.cleanup()

	adminCtx := actorContext(uuid.New(), "dispatcher")

	createResp, err := grpcApp.client.CreateCategory(adminCtx, &ticketv1.CreateCategoryRequest{
		Code:        uniqueCode("grpc-inactive"),
		Name:        "gRPC inactive category",
		Description: "Created to verify optional is_active=false",
	})

	if err != nil {
		t.Fatalf("grpc create category failed: %v", err)
	}

	isActive := false
	updateResp, err := grpcApp.client.UpdateCategory(adminCtx, &ticketv1.UpdateCategoryRequest{
		CategoryId: createResp.GetCategory().GetId(),
		IsActive:   &isActive,
	})

	if err != nil {
		t.Fatalf("grpc update category failed: %v", err)
	}

	if updateResp.GetCategory().GetIsActive() {
		t.Fatal("expected category to be inactive after explicit is_active=false")
	}

	allResp, err := grpcApp.client.ListCategories(adminCtx, &ticketv1.ListCategoriesRequest{
		OnlyActive: boolPtr(false),
		Limit:      100,
	})

	if err != nil {
		t.Fatalf("grpc list all categories failed: %v", err)
	}

	foundInactive := false
	for _, category := range allResp.GetCategories() {

		if category.GetId() == createResp.GetCategory().GetId() {
			foundInactive = !category.GetIsActive()
		}

	}

	if !foundInactive {
		t.Fatal("expected inactive category to be present when only_active is false")
	}

	activeResp, err := grpcApp.client.ListCategories(adminCtx, &ticketv1.ListCategoriesRequest{
		OnlyActive: boolPtr(true),
		Limit:      100,
	})

	if err != nil {
		t.Fatalf("grpc list active categories failed: %v", err)
	}

	for _, category := range activeResp.GetCategories() {

		if category.GetId() == createResp.GetCategory().GetId() {
			t.Fatal("expected inactive category to be absent when only_active is true")
		}

	}
}

func TestTicketGRPCIntegration_CreateRequestReplayAndDuplicate(t *testing.T) {
	app := newGRPCTestApp(t)
	defer app.cleanup()
	adminCtx := actorContext(uuid.New(), "admin")
	category, err := app.client.CreateCategory(adminCtx, &ticketv1.CreateCategoryRequest{
		Code: uniqueCode("grpc-request"), Name: "Resident reports",
	})
	if err != nil {
		t.Fatalf("create category: %v", err)
	}
	firstUser, secondUser := uuid.New(), uuid.New()
	key := uuid.NewString()
	firstCtx := metadata.AppendToOutgoingContext(actorContext(firstUser, "user"), "x-idempotency-key", key)
	secondCtx := metadata.AppendToOutgoingContext(actorContext(secondUser, "user"), "x-idempotency-key", key)
	request := &ticketv1.CreateRequestRequest{
		DepartmentId: uuid.NewString(),
		CategoryId:   category.GetCategory().GetId(),
		UserId:       firstUser.String(),
		Title:        "First report",
		Description:  "Damaged pavement",
		Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
		Address:      "Moscow, First street 1",
		Latitude:     55.751244,
		Longitude:    37.618423,
	}
	first, err := app.client.CreateRequest(firstCtx, request)
	if err != nil || first.GetRequest().GetId() == "" || first.GetIncident().GetId() == "" || first.GetDuplicateMatched() {
		t.Fatalf("create first report: %v, %v", first, err)
	}
	replay, err := app.client.CreateRequest(firstCtx, request)
	if err != nil || replay.GetRequest().GetId() != first.GetRequest().GetId() || replay.GetIncident().GetId() != first.GetIncident().GetId() || replay.GetDuplicateMatched() {
		t.Fatalf("replay first report: %v, %v", replay, err)
	}
	request.Title = "Different body with the same key"
	if _, err = app.client.CreateRequest(firstCtx, request); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("expected conflict for mismatched payload, got %v", err)
	}
	request.UserId = secondUser.String()
	second, err := app.client.CreateRequest(secondCtx, request)
	if err != nil || !second.GetDuplicateMatched() || second.GetIncident().GetId() != first.GetIncident().GetId() ||
		second.GetRequest().GetId() == first.GetRequest().GetId() || second.GetRequest().GetUserId() != secondUser.String() {
		t.Fatalf("create second report on same incident: %v, %v", second, err)
	}
}

func TestTicketGRPCIntegration_MultiDepartmentIncidentLifecycle(t *testing.T) {
	grpcApp := newGRPCTestApp(t)
	defer grpcApp.cleanup()

	adminID := uuid.New()
	firstDispatcherID := uuid.New()
	dispatcherID := uuid.New()
	firstDepartmentID := uuid.New()
	secondDepartmentID := uuid.New()
	adminCtx := actorContext(adminID, "admin")
	firstDispatcherCtx := metadata.AppendToOutgoingContext(
		actorContext(firstDispatcherID, "dispatcher"), "x-actor-department-id", firstDepartmentID.String(),
	)
	dispatcherCtx := metadata.AppendToOutgoingContext(
		actorContext(dispatcherID, "dispatcher"),
		"x-actor-department-id",
		secondDepartmentID.String(),
	)

	categoryResponse, err := grpcApp.client.CreateCategory(adminCtx, &ticketv1.CreateCategoryRequest{
		Code:        uniqueCode("grpc-multidepartment"),
		Name:        "Multi-department incident",
		Description: "Category for the composite incident gRPC integration test",
	})

	if err != nil {
		t.Fatalf("CreateCategory() error = %v, want nil", err)
	}

	// Только диспетчер своего ведомства заводит работу; SUMMARY не назначается бригаде.
	firstWorkCtx := metadata.AppendToOutgoingContext(firstDispatcherCtx, "x-ticket-intake-kind", "WORK_PART")
	first, err := grpcApp.client.CreateRequest(firstWorkCtx, &ticketv1.CreateRequestRequest{
		DepartmentId: firstDepartmentID.String(),
		CategoryId:   categoryResponse.GetCategory().GetId(),
		UserId:       firstDispatcherID.String(),
		Title:        "First incident part",
		Description:  "Work owned by the first department",
		Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
		Address:      "Moscow, First street 1",
		Latitude:     55.751244,
		Longitude:    37.618423,
	})

	if err != nil {
		t.Fatalf("CreateRequest(first department) error = %v, want nil", err)
	}

	secondWorkCtx := metadata.AppendToOutgoingContext(dispatcherCtx, "x-ticket-intake-kind", "WORK_PART")
	second, err := grpcApp.client.CreateRequest(secondWorkCtx, &ticketv1.CreateRequestRequest{
		DepartmentId: secondDepartmentID.String(),
		CategoryId:   categoryResponse.GetCategory().GetId(),
		UserId:       dispatcherID.String(),
		Title:        "Second incident part",
		Description:  "Work owned by the second department",
		Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
		Address:      "Moscow, Second street 2",
		Latitude:     55.761244,
		Longitude:    37.628423,
	})

	if err != nil {
		t.Fatalf("CreateRequest(second department) error = %v, want nil", err)
	}

	attached, err := grpcApp.client.AttachRequest(dispatcherCtx, &ticketv1.AttachRequestRequest{
		IncidentId: first.GetIncident().GetId(),
		RequestId:  second.GetRequest().GetId(),
		Reason:     "Both departments resolve one city incident",
	})

	if err != nil {
		t.Fatalf("AttachRequest(cross-department dispatcher) error = %v, want nil", err)
	}

	if attached.GetRequest().GetIncidentId() != first.GetIncident().GetId() {
		t.Errorf(
			"AttachRequest().Request.IncidentId = %q, want %q",
			attached.GetRequest().GetIncidentId(),
			first.GetIncident().GetId(),
		)
	}

	composition, err := grpcApp.client.ListIncidentRequests(dispatcherCtx, &ticketv1.ListIncidentRequestsRequest{
		IncidentId: first.GetIncident().GetId(),
		Limit:      100,
	})

	if err != nil {
		t.Fatalf("ListIncidentRequests(dispatcher part department) error = %v, want nil", err)
	}

	if composition.GetTotal() != 2 || len(composition.GetRequests()) != 2 {
		t.Fatalf(
			"ListIncidentRequests() = %d requests, total %d, want 2 and 2",
			len(composition.GetRequests()),
			composition.GetTotal(),
		)
	}

	detached, err := grpcApp.client.DetachRequest(dispatcherCtx, &ticketv1.DetachRequestRequest{
		RequestId: second.GetRequest().GetId(),
		Reason:    "Verify dispatcher can remove its department part",
	})

	if err != nil {
		t.Fatalf("DetachRequest(dispatcher part department) error = %v, want nil", err)
	}

	if detached.GetRequest().GetIncidentId() != "" {
		t.Errorf("DetachRequest().Request.IncidentId = %q, want empty", detached.GetRequest().GetIncidentId())
	}

	_, err = grpcApp.client.AttachRequest(dispatcherCtx, &ticketv1.AttachRequestRequest{
		IncidentId: first.GetIncident().GetId(),
		RequestId:  second.GetRequest().GetId(),
		Reason:     "Restore composite incident after detach verification",
	})

	if err != nil {
		t.Fatalf("AttachRequest(restore composition) error = %v, want nil", err)
	}

	owner := uuid.New()
	report := createResidentReport(t, grpcApp.client, owner, firstDepartmentID, categoryResponse.GetCategory().GetId())
	if report.GetIncident().GetId() != first.GetIncident().GetId() || !report.GetDuplicateMatched() {
		t.Fatalf("resident report attached to %s, want summary %s", report.GetIncident().GetId(), first.GetIncident().GetId())
	}

	// Обычная смена статуса не заменяет назначение конкретной бригады.
	_, err = grpcApp.client.ChangeTicketStatus(firstDispatcherCtx, &ticketv1.ChangeTicketStatusRequest{
		TicketId: first.GetRequest().GetId(), NewStatus: ticketv1.TicketStatus_TICKET_STATUS_ASSIGNED,
		ChangedBy: firstDispatcherID.String(),
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ChangeTicketStatus(ASSIGNED) = %v, want FailedPrecondition", err)
	}

	_, err = grpcApp.client.AssignBrigade(firstDispatcherCtx, &ticketv1.AssignBrigadeRequest{
		TicketId: first.GetIncident().GetId(), BrigadeId: uuid.NewString(), AssignedBy: firstDispatcherID.String(),
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("AssignBrigade(SUMMARY) = %v, want FailedPrecondition", err)
	}

	_, err = grpcApp.client.CompleteTicket(adminCtx, &ticketv1.CompleteTicketRequest{
		TicketId:    first.GetIncident().GetId(),
		CompletedBy: adminID.String(),
		Comment:     "Must not close before all parts",
	})

	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CompleteTicket(incomplete incident) code = %s, want %s; error = %v", status.Code(err), codes.FailedPrecondition, err)
	}

	transitionTicketToInProgress(t, grpcApp.client, firstDispatcherCtx, first.GetRequest().GetId(), firstDispatcherID)
	transitionTicketToInProgress(t, grpcApp.client, dispatcherCtx, second.GetRequest().GetId(), dispatcherID)

	_, err = grpcApp.client.CompleteTicket(firstDispatcherCtx, &ticketv1.CompleteTicketRequest{
		TicketId:    first.GetRequest().GetId(),
		CompletedBy: firstDispatcherID.String(),
		Comment:     "First department completed its work",
	})

	if err != nil {
		t.Fatalf("CompleteTicket(first part) error = %v, want nil", err)
	}

	incidentAfterFirstPart, err := grpcApp.client.GetTicket(adminCtx, &ticketv1.GetTicketRequest{
		TicketId: first.GetIncident().GetId(),
	})

	if err != nil {
		t.Fatalf("GetTicket(incident after first part) error = %v, want nil", err)
	}

	// Сводка остаётся открытой до завершения последней обязательной работы.
	if got := incidentAfterFirstPart.GetTicket().GetStatus(); got != ticketv1.TicketStatus_TICKET_STATUS_NEW {
		t.Fatalf("summary after first work part = %s, want NEW", got)
	}

	_, err = grpcApp.client.CompleteTicket(dispatcherCtx, &ticketv1.CompleteTicketRequest{
		TicketId:    second.GetRequest().GetId(),
		CompletedBy: dispatcherID.String(),
		Comment:     "Second department completed its work",
	})

	if err != nil {
		t.Fatalf("CompleteTicket(second part) error = %v, want nil", err)
	}

	completedIncident, err := grpcApp.client.GetTicket(adminCtx, &ticketv1.GetTicketRequest{
		TicketId: first.GetIncident().GetId(),
	})

	if err != nil {
		t.Fatalf("GetTicket(completed incident) error = %v, want nil", err)
	}

	if completedIncident.GetTicket().GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_DONE {
		t.Errorf(
			"GetTicket(completed incident).Status = %s, want %s",
			completedIncident.GetTicket().GetStatus(),
			ticketv1.TicketStatus_TICKET_STATUS_DONE,
		)
	}

	assertReportOutcome(t, grpcApp.app, report, owner, dispatcherID, "DONE")
}

// transitionTicketToInProgress начинает работу только после подтверждённого назначения бригады.
func transitionTicketToInProgress(
	t *testing.T,
	client ticketv1.TicketServiceClient,
	ctx context.Context,
	ticketID string,
	changedBy uuid.UUID,
) {
	t.Helper()

	brigadeID := uuid.NewString()
	assigned, err := client.AssignBrigade(ctx, &ticketv1.AssignBrigadeRequest{
		TicketId: ticketID, BrigadeId: brigadeID, AssignedBy: changedBy.String(),
	})
	if err != nil {
		t.Fatalf("AssignBrigade(%s): %v", ticketID, err)
	}

	ticket := assigned.GetTicket()
	if ticket.GetBrigadeId() != brigadeID || ticket.GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_ASSIGNED {
		t.Fatalf("AssignBrigade(%s): got brigade %q, status %s", ticketID, ticket.GetBrigadeId(), ticket.GetStatus())
	}

	started, err := client.ChangeTicketStatus(ctx, &ticketv1.ChangeTicketStatusRequest{
		TicketId: ticketID, ChangedBy: changedBy.String(), NewStatus: ticketv1.TicketStatus_TICKET_STATUS_IN_PROGRESS,
	})
	if err != nil {
		t.Fatalf("ChangeTicketStatus(%s, IN_PROGRESS): %v", ticketID, err)
	}

	if got := started.GetTicket().GetStatus(); got != ticketv1.TicketStatus_TICKET_STATUS_IN_PROGRESS {
		t.Fatalf("ChangeTicketStatus(%s, IN_PROGRESS): got %s", ticketID, got)
	}
}

func float64Ptr(value float64) *float64 {
	return &value
}

func TestTicketGRPCIntegration_PermissionDeniedWithoutPrivilegedRole(t *testing.T) {
	grpcApp := newGRPCTestApp(t)
	defer grpcApp.cleanup()

	userCtx := actorContext(uuid.New())

	_, err := grpcApp.client.CreateCategory(userCtx, &ticketv1.CreateCategoryRequest{
		Code: "grpc-denied",
		Name: "Denied category",
	})

	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}

}
