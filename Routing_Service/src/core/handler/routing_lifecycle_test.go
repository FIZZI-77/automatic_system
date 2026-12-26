package handler

import (
	"context"
	"testing"

	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"routing/models"
)

// currentTicketStub возвращает авторизованную версию заявки для проверки маршрутизации.
type currentTicketStub struct {
	ticketAccessStub
	ticket *ticketv1.Ticket
}

func (s currentTicketStub) GetTicket(context.Context, *ticketv1.GetTicketRequest, ...grpc.CallOption) (*ticketv1.GetTicketResponse, error) {
	return &ticketv1.GetTicketResponse{Ticket: s.ticket}, nil
}

// recalcStub запоминает, какую цель и отметку о посещении реально передал обработчик.
type recalcStub struct {
	routeAccessStub
	request *models.RecalculateRouteInput
}

func (s *recalcStub) RecalculateRoute(_ context.Context, in *models.RecalculateRouteInput) (*models.Route, error) {
	s.request = in
	return s.route, nil
}

func TestRecalculationReadsAuthoritativeTicketAndAbsoluteStops(t *testing.T) {
	ticket := &ticketv1.Ticket{Id: uuid.NewString(), Status: ticketv1.TicketStatus_TICKET_STATUS_ASSIGNED, Latitude: 55, Longitude: 37}
	svc := &recalcStub{routeAccessStub: routeAccessStub{route: &models.Route{ID: uuid.NewString(), TicketID: ticket.Id}}}
	h := New(svc, currentTicketStub{ticket: ticket}, nil)
	md, _ := metadata.FromIncomingContext(routeActor("dispatcher"))
	md.Set("x-route-completed-waypoints", "2")
	ctx := metadata.NewIncomingContext(context.Background(), md)
	req := &routingv1.RecalculateRouteRequest{Id: svc.route.ID, CurrentPosition: &routingv1.Point{Latitude: 50, Longitude: 35}}

	if _, err := h.RecalculateRoute(ctx, req); err != nil {
		t.Fatal(err)
	}
	if svc.request.Destination == nil || *svc.request.Destination != (models.Point{Latitude: 55, Longitude: 37}) || svc.request.CompletedWaypoints == nil || *svc.request.CompletedWaypoints != 2 {
		t.Fatalf("unexpected recalculation: %+v", svc.request)
	}

	ticket.Status = ticketv1.TicketStatus_TICKET_STATUS_CANCELED
	svc.request = nil
	if _, err := h.RecalculateRoute(ctx, req); status.Code(err) != codes.FailedPrecondition || svc.request != nil {
		t.Fatalf("terminal recalculation passed: %v", err)
	}

	if _, err := h.CreateRoute(ctx, &routingv1.CreateRouteRequest{TicketId: ticket.Id}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("terminal creation passed: %v", err)
	}
}
