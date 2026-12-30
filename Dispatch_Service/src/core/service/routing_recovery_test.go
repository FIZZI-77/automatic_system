package service

import (
	"context"
	"dispatch/models"
	"dispatch/src/core/repository"
	"errors"
	locationv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/location/v1"
	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"testing"
	"time"
)

func TestAutomaticDispatchWithoutRouting(t *testing.T) {
	for _, tt := range []struct {
		name   string
		resume bool
	}{{"complete auto workflow", false}, {"restart after degraded confirm persisted", true}} {
		t.Run(tt.name, func(t *testing.T) {
			pool := recoveryPool(t)
			repo := repository.New(pool, pool)
			actor, department, brigade, ticketID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			tickets := &fallbackTickets{ticket: &ticketv1.Ticket{Id: ticketID.String(), DepartmentId: department.String(), CategoryId: uuid.NewString(), Priority: ticketv1.TicketPriority_TICKET_PRIORITY_HIGH, Status: ticketv1.TicketStatus_TICKET_STATUS_NEW}}
			brigades := &fallbackBrigades{ids: []uuid.UUID{brigade}}
			locations := &fallbackLocations{locations: map[string]*locationv1.CurrentLocation{brigade.String(): {SignalStatus: locationv1.SignalStatus_SIGNAL_STATUS_ONLINE, Position: &locationv1.Position{Latitude: .01}}}}
			routing := &fallbackRouting{err: status.Error(codes.Unavailable, "routing offline")}
			svc := &Service{repo: repo, deps: Dependencies{Tickets: tickets, Brigades: brigades, Location: locations, Routing: routing}, ttl: time.Minute, log: zap.NewNop()}
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-actor-user-id", actor.String(), "x-actor-roles", "admin"))
			var op *models.Operation
			var err error
			if tt.resume {
				op, err = repo.Create(ctx, models.CreateOperationInput{TicketID: ticketID, DepartmentID: department, CategoryID: uuid.New(), RequestedBy: actor, Mode: models.ModeAutomatic, TTL: time.Minute})
				if err != nil {
					t.Fatal(err)
				}
				op, err = repo.SetReserved(ctx, op.ID, brigade, op.Version)
				if err != nil {
					t.Fatal(err)
				}
				op, err = repo.BeginConfirmWithoutRoute(ctx, op.ID, op.Version)
				if err != nil {
					t.Fatal(err)
				}
				// Новый экземпляр восстанавливает операцию только по сохранённой записи CONFIRMING.
				svc = &Service{repo: repository.New(pool, pool), deps: Dependencies{Tickets: tickets}, log: zap.NewNop()}
				op, err = svc.resumeAutomatic(ctx, op, &models.AutoInput{TicketID: ticketID, RequestedBy: actor})
			} else {
				op, err = svc.AutoDispatch(ctx, &models.AutoInput{TicketID: ticketID, RequestedBy: actor, CandidateLimit: 1})
			}
			if err != nil || op.Status != models.StatusAssigned || op.RouteID != nil || op.BrigadeID == nil || *op.BrigadeID != brigade || tickets.assigned != 1 {
				t.Fatalf("AutoDispatch(outage/resume=%v) = %+v, %v assignments=%d; want assigned without route", tt.resume, op, err, tickets.assigned)
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM dispatch_outbox_events WHERE aggregate_id=$1 AND event_type='dispatch.routing_degraded'`, op.ID).Scan(&count); err != nil || count != 1 {
				t.Fatalf("degraded outbox count = %d, %v; want 1", count, err)
			}
			var degraded bool
			if err := pool.QueryRow(ctx, `SELECT (payload->>'routing_degraded')::boolean FROM dispatch_outbox_events WHERE aggregate_id=$1 AND event_type='dispatch.assigned'`, op.ID).Scan(&degraded); err != nil || !degraded {
				t.Fatalf("assigned event routing_degraded = %v, %v; want true", degraded, err)
			}
		})
	}
}
func TestManualConfirmStillRequiresRoute(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	actor, department, brigade := uuid.New(), uuid.New(), uuid.New()
	op := reservedOperation(t, repo, actor, department, brigade)
	if _, err := repo.BeginConfirmWithoutRoute(t.Context(), op.ID, op.Version); !errors.Is(err, models.ErrConflict) {
		t.Fatalf("BeginConfirmWithoutRoute(manual) = %v; want conflict", err)
	}
	tickets := &fallbackTickets{ticket: &ticketv1.Ticket{Status: ticketv1.TicketStatus_TICKET_STATUS_NEW}}
	brigades := &fallbackBrigades{}
	svc := &Service{repo: repo, log: zap.NewNop(), deps: Dependencies{Tickets: tickets, Brigades: brigades, Location: &fallbackLocations{locations: map[string]*locationv1.CurrentLocation{brigade.String(): {SignalStatus: locationv1.SignalStatus_SIGNAL_STATUS_ONLINE, Position: &locationv1.Position{}}}}, Routing: &fallbackRouting{err: status.Error(codes.Unavailable, "routing offline")}}}
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-actor-roles", "admin"))
	if _, err := svc.Confirm(ctx, &models.ConfirmInput{ID: op.ID, ConfirmedBy: actor, ExpectedVersion: op.Version}); status.Code(err) != codes.Unavailable {
		t.Fatalf("Confirm(manual outage) = %v; want unavailable", err)
	}
	stored, err := repo.Get(ctx, op.ID)
	if err != nil || stored.Status != models.StatusFailed || !stored.ReleasePending || tickets.assigned != 0 || brigades.released != 0 {
		t.Fatalf("manual outage state = %+v, %v assignments=%d releases=%d", stored, err, tickets.assigned, brigades.released)
	}
}

func TestAutomaticRoutingFallbackCompensatesAssignmentFailure(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	ctx := t.Context()
	actor, department, brigade, ticketID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	op, err := repo.Create(ctx, models.CreateOperationInput{TicketID: ticketID, DepartmentID: department, CategoryID: uuid.New(), RequestedBy: actor, Mode: models.ModeAutomatic, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	op, err = repo.SetReserved(ctx, op.ID, brigade, op.Version)
	if err != nil {
		t.Fatal(err)
	}
	op, err = repo.BeginConfirmWithoutRoute(ctx, op.ID, op.Version)
	if err != nil {
		t.Fatal(err)
	}
	brigades := &fallbackBrigades{}
	tickets := &fallbackTickets{ticket: &ticketv1.Ticket{Status: ticketv1.TicketStatus_TICKET_STATUS_NEW}, assignErr: status.Error(codes.FailedPrecondition, "ticket assignment rejected")}
	svc := &Service{repo: repo, log: zap.NewNop(), deps: Dependencies{Tickets: tickets, Brigades: brigades}}
	if _, err := svc.finishConfirm(ctx, op, actor); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("finishConfirm(no route, assignment failure) = %v; want failed precondition", err)
	}
	stored, err := repo.Get(ctx, op.ID)
	if err != nil || stored.Status != models.StatusFailed || stored.ReleasePending || brigades.released != 1 {
		t.Fatalf("compensated operation = %+v, %v releases=%d; want FAILED with released reservation", stored, err, brigades.released)
	}
}

type lostAssignmentReply struct {
	ticketv1.TicketServiceClient
	brigadeID string
	writes    int
	outage    bool
}

func (c *lostAssignmentReply) AssignBrigade(_ context.Context, req *ticketv1.AssignBrigadeRequest, _ ...grpc.CallOption) (*ticketv1.AssignBrigadeResponse, error) {
	if c.brigadeID != "" {
		return nil, status.Error(codes.FailedPrecondition, "ticket already assigned")
	}
	c.brigadeID = req.GetBrigadeId()
	c.writes++
	c.outage = true
	return nil, status.Error(codes.DeadlineExceeded, "response lost after assignment committed")
}

func (c *lostAssignmentReply) GetTicket(context.Context, *ticketv1.GetTicketRequest, ...grpc.CallOption) (*ticketv1.GetTicketResponse, error) {
	if c.outage {
		return nil, status.Error(codes.Unavailable, "ticket unavailable for reconciliation")
	}
	return &ticketv1.GetTicketResponse{Ticket: &ticketv1.Ticket{BrigadeId: c.brigadeID}}, nil
}

type routeCancellationCounter struct {
	routingv1.RoutingServiceClient
	calls int
	err   error
	route *routingv1.Route
}

func (c *routeCancellationCounter) GetRoute(context.Context, *routingv1.GetRouteRequest, ...grpc.CallOption) (*routingv1.GetRouteResponse, error) {
	if c.route == nil {
		return nil, status.Error(codes.NotFound, "no route observed yet")
	}

	return &routingv1.GetRouteResponse{Route: c.route}, nil
}

func (c *routeCancellationCounter) SetRouteStatus(context.Context, *routingv1.SetRouteStatusRequest, ...grpc.CallOption) (*routingv1.SetRouteStatusResponse, error) {
	c.calls++

	if c.err != nil {
		return nil, c.err
	}

	c.route.Status = routingv1.RouteStatus_ROUTE_STATUS_CANCELLED

	return &routingv1.SetRouteStatusResponse{Route: c.route}, nil
}

func TestConfirmRecoversWhenTicketReplyIsLost(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	ctx := t.Context()
	actor, department, brigade, route := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	op := reservedOperation(t, repo, actor, department, brigade)
	op, err := repo.BeginConfirm(ctx, op.ID, route, op.Version)
	if err != nil {
		t.Fatal(err)
	}
	tickets := &lostAssignmentReply{}
	brigades := &fallbackBrigades{}
	routes := &routeCancellationCounter{}
	deps := Dependencies{Tickets: tickets, Brigades: brigades, Routing: routes}
	svc := &Service{repo: repo, deps: deps}
	if _, err := svc.finishConfirm(ctx, op, actor); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("first confirmation: got %v, want DeadlineExceeded", err)
	}
	persisted, err := repo.Get(ctx, op.ID)
	if err != nil || persisted.Status != models.StatusConfirming || persisted.ReleasePending {
		t.Fatalf("after lost response: got %+v, %v, want uncompensated CONFIRMING", persisted, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE dispatch_operations SET expires_at=now()-interval '1 second' WHERE id=$1", op.ID); err != nil {
		t.Fatal(err)
	}
	tickets.outage = false
	restarted := &Service{repo: repository.New(pool, pool), deps: deps}
	if err := restarted.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	persisted, err = repo.Get(ctx, op.ID)
	if err != nil || persisted.Status != models.StatusAssigned || persisted.RouteID == nil || *persisted.RouteID != route {
		t.Fatalf("after restart: got %+v, %v, want ASSIGNED with original route", persisted, err)
	}
	if tickets.writes != 1 || tickets.brigadeID != brigade.String() || brigades.released != 0 || routes.calls != 0 {
		t.Fatalf("after restart: writes=%d brigade=%s releases=%d cancellations=%d", tickets.writes, tickets.brigadeID, brigades.released, routes.calls)
	}
}

func TestRouteCancellationRecoversAfterRestart(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	ctx := t.Context()
	actor, department, brigade, route := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	op := reservedOperation(t, repo, actor, department, brigade)
	op, err := repo.BeginConfirm(ctx, op.ID, route, op.Version)
	if err != nil {
		t.Fatal(err)
	}
	tickets := &fallbackTickets{
		ticket:    &ticketv1.Ticket{Status: ticketv1.TicketStatus_TICKET_STATUS_NEW},
		assignErr: status.Error(codes.FailedPrecondition, "ticket rejected assignment"),
	}
	brigades := &fallbackBrigades{}
	routes := &routeCancellationCounter{
		err: status.Error(codes.Unavailable, "routing offline"),
		route: &routingv1.Route{
			Id: route.String(), TicketId: op.TicketID.String(), BrigadeId: brigade.String(),
			Status: routingv1.RouteStatus_ROUTE_STATUS_PLANNED,
		},
	}
	deps := Dependencies{Tickets: tickets, Brigades: brigades, Routing: routes}
	svc := &Service{repo: repo, deps: deps}
	if _, err := svc.finishConfirm(ctx, op, actor); err == nil {
		t.Fatal("confirmation unexpectedly succeeded")
	}
	persisted, err := repo.Get(ctx, op.ID)
	if err != nil || persisted.Status != models.StatusFailed || !persisted.ReleasePending || brigades.released != 0 {
		t.Fatalf("after routing outage: operation=%+v releases=%d err=%v", persisted, brigades.released, err)
	}
	routes.err = nil
	restarted := &Service{repo: repository.New(pool, pool), deps: deps}
	if err := restarted.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	persisted, err = repo.Get(ctx, op.ID)
	if err != nil || persisted.ReleasePending || routes.calls != 2 || brigades.released != 1 {
		t.Fatalf("after recovery: operation=%+v cancellations=%d releases=%d err=%v", persisted, routes.calls, brigades.released, err)
	}
}
