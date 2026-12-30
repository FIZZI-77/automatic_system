package service

import (
	"context"
	"errors"
	"testing"

	"dispatch/models"

	routingv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/routing/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type routeLookupResult struct {
	route *routingv1.Route
	err   error
}

type ownedRouteClient struct {
	routingv1.RoutingServiceClient
	t           *testing.T
	id          uuid.UUID
	reads       []routeLookupResult
	cancel      routeLookupResult
	readCalls   int
	cancelCalls int
}

func (c *ownedRouteClient) GetRoute(_ context.Context, request *routingv1.GetRouteRequest, _ ...grpc.CallOption) (*routingv1.GetRouteResponse, error) {
	c.t.Helper()

	if request.GetId() != c.id.String() || c.readCalls >= len(c.reads) {
		c.t.Fatalf("unexpected read %d of route %s", c.readCalls, request.GetId())
	}

	result := c.reads[c.readCalls]
	c.readCalls++

	return &routingv1.GetRouteResponse{Route: result.route}, result.err
}

func (c *ownedRouteClient) SetRouteStatus(_ context.Context, request *routingv1.SetRouteStatusRequest, _ ...grpc.CallOption) (*routingv1.SetRouteStatusResponse, error) {
	c.t.Helper()
	c.cancelCalls++

	if request.GetId() != c.id.String() || request.GetStatus() != routingv1.RouteStatus_ROUTE_STATUS_CANCELLED {
		c.t.Fatalf("unexpected cancellation: %v", request)
	}

	return &routingv1.SetRouteStatusResponse{Route: c.cancel.route}, c.cancel.err
}

func TestCancelOwnedRoute(t *testing.T) {
	t.Parallel()

	id, ticket, brigade := uuid.New(), uuid.New(), uuid.New()
	operation := &models.Operation{ID: uuid.New(), TicketID: ticket, BrigadeID: &brigade, RouteID: &id}

	matching := func(state routingv1.RouteStatus) *routingv1.Route {
		return &routingv1.Route{Id: id.String(), TicketId: ticket.String(), BrigadeId: brigade.String(), Status: state}
	}

	active := matching(routingv1.RouteStatus_ROUTE_STATUS_ACTIVE)
	planned := matching(routingv1.RouteStatus_ROUTE_STATUS_PLANNED)
	cancelled := matching(routingv1.RouteStatus_ROUTE_STATUS_CANCELLED)
	completed := matching(routingv1.RouteStatus_ROUTE_STATUS_COMPLETED)

	foreignTicket := matching(routingv1.RouteStatus_ROUTE_STATUS_CANCELLED)
	foreignTicket.TicketId = uuid.NewString()

	foreignBrigade := matching(routingv1.RouteStatus_ROUTE_STATUS_ACTIVE)
	foreignBrigade.BrigadeId = uuid.NewString()

	foreignRoute := matching(routingv1.RouteStatus_ROUTE_STATUS_CANCELLED)
	foreignRoute.Id = uuid.NewString()

	notFound := status.Error(codes.NotFound, "route or underlying ticket not found")
	conflict := status.Error(codes.AlreadyExists, "route already closed")
	timeout := status.Error(codes.DeadlineExceeded, "response lost")
	denied := status.Error(codes.PermissionDenied, "ticket access denied")

	for _, tt := range []struct {
		name       string
		reads      []routeLookupResult
		cancel     routeLookupResult
		wantCode   codes.Code
		wantReview string
		wantWrites int
	}{
		{name: "cancelled replay", reads: []routeLookupResult{{route: cancelled}}},
		{name: "planned with acknowledgement", reads: []routeLookupResult{{route: planned}}, cancel: routeLookupResult{route: cancelled}, wantWrites: 1},
		{name: "active with confirmed cancellation", reads: []routeLookupResult{{route: active}}, cancel: routeLookupResult{route: cancelled}, wantWrites: 1},
		{name: "AlreadyExists on repeat", reads: []routeLookupResult{{route: active}, {route: cancelled}}, cancel: routeLookupResult{err: conflict}, wantWrites: 1},
		{name: "lost acknowledgement", reads: []routeLookupResult{{route: planned}, {route: cancelled}}, cancel: routeLookupResult{err: timeout}, wantWrites: 1},
		{name: "empty acknowledgement", reads: []routeLookupResult{{route: planned}, {route: cancelled}}, wantWrites: 1},
		{name: "active after AlreadyExists", reads: []routeLookupResult{{route: active}, {route: active}}, cancel: routeLookupResult{err: conflict}, wantCode: codes.AlreadyExists, wantWrites: 1},
		{name: "active after successful response", reads: []routeLookupResult{{route: planned}, {route: active}}, cancel: routeLookupResult{route: active}, wantCode: codes.Aborted, wantWrites: 1},
		{name: "not found is not safe", reads: []routeLookupResult{{err: notFound}}, wantCode: codes.NotFound},
		{name: "authorization denied is not safe", reads: []routeLookupResult{{err: denied}}, wantCode: codes.PermissionDenied},
		{name: "not found after cancel", reads: []routeLookupResult{{route: planned}}, cancel: routeLookupResult{err: notFound}, wantCode: codes.NotFound, wantWrites: 1},
		{name: "denied cancel", reads: []routeLookupResult{{route: planned}}, cancel: routeLookupResult{err: denied}, wantCode: codes.PermissionDenied, wantWrites: 1},
		{name: "not found after lost response", reads: []routeLookupResult{{route: planned}, {err: notFound}}, cancel: routeLookupResult{err: timeout}, wantCode: codes.NotFound, wantWrites: 1},
		{name: "foreign ticket even if cancelled", reads: []routeLookupResult{{route: foreignTicket}}, wantReview: "ROUTE_IDENTITY_MISMATCH"},
		{name: "foreign brigade", reads: []routeLookupResult{{route: foreignBrigade}}, wantReview: "ROUTE_IDENTITY_MISMATCH"},
		{name: "foreign route ID", reads: []routeLookupResult{{route: foreignRoute}}, wantReview: "ROUTE_IDENTITY_MISMATCH"},
		{name: "empty lookup", reads: []routeLookupResult{{}}, wantReview: "ROUTE_IDENTITY_MISMATCH"},
		{name: "foreign acknowledgement", reads: []routeLookupResult{{route: planned}}, cancel: routeLookupResult{route: foreignRoute}, wantReview: "ROUTE_IDENTITY_MISMATCH", wantWrites: 1},
		{name: "foreign verification", reads: []routeLookupResult{{route: planned}, {route: foreignTicket}}, cancel: routeLookupResult{err: timeout}, wantReview: "ROUTE_IDENTITY_MISMATCH", wantWrites: 1},
		{name: "completed is not cancelled", reads: []routeLookupResult{{route: completed}}, wantReview: "ROUTE_NOT_CANCELLABLE"},
		{name: "concurrently completed", reads: []routeLookupResult{{route: active}, {route: completed}}, cancel: routeLookupResult{err: conflict}, wantReview: "ROUTE_NOT_CANCELLABLE", wantWrites: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &ownedRouteClient{t: t, id: id, reads: tt.reads, cancel: tt.cancel}
			svc := &Service{deps: Dependencies{Routing: client}}
			err := svc.cancelOwnedRoute(t.Context(), operation, id)

			if tt.wantReview != "" {
				var review cleanupReviewError
				if !errors.As(err, &review) || review.reason != tt.wantReview {
					t.Fatalf("got %v, want review %s", err, tt.wantReview)
				}
			} else if status.Code(err) != tt.wantCode {
				t.Fatalf("got %v, want code %s", err, tt.wantCode)
			}

			if client.readCalls != len(tt.reads) || client.cancelCalls != tt.wantWrites {
				t.Fatalf("reads=%d cancellations=%d; want %d, %d", client.readCalls, client.cancelCalls, len(tt.reads), tt.wantWrites)
			}
		})
	}
}

func TestCancelOwnedRouteAfterLateCreate(t *testing.T) {
	t.Parallel()

	id, ticket, brigade := uuid.New(), uuid.New(), uuid.New()
	operation := &models.Operation{ID: id, TicketID: ticket, BrigadeID: &brigade, RouteCleanupID: &id}

	planned := &routingv1.Route{Id: id.String(), TicketId: ticket.String(), BrigadeId: brigade.String(), Status: routingv1.RouteStatus_ROUTE_STATUS_PLANNED}
	cancelled := &routingv1.Route{Id: id.String(), TicketId: ticket.String(), BrigadeId: brigade.String(), Status: routingv1.RouteStatus_ROUTE_STATUS_CANCELLED}

	client := &ownedRouteClient{
		t: t, id: id,
		reads:  []routeLookupResult{{err: status.Error(codes.NotFound, "create not committed yet")}, {route: planned}},
		cancel: routeLookupResult{route: cancelled},
	}
	svc := &Service{deps: Dependencies{Routing: client}}

	if err := svc.cancelOwnedRoute(t.Context(), operation, id); status.Code(err) != codes.NotFound || client.cancelCalls != 0 {
		t.Fatalf("unconfirmed absence must not release a brigade: err=%v cancellations=%d", err, client.cancelCalls)
	}

	if err := svc.cancelOwnedRoute(t.Context(), operation, id); err != nil || client.cancelCalls != 1 {
		t.Fatalf("late-created route must be cancelled on retry: err=%v cancellations=%d", err, client.cancelCalls)
	}
}

func TestCancelOwnedRouteRejectsUnrecordedRoute(t *testing.T) {
	t.Parallel()

	recorded, other, ticket, brigade := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	op := &models.Operation{ID: uuid.New(), TicketID: ticket, BrigadeID: &brigade, RouteID: &recorded}

	client := &ownedRouteClient{t: t, id: other}
	svc := &Service{deps: Dependencies{Routing: client}}

	var review cleanupReviewError
	if err := svc.cancelOwnedRoute(t.Context(), op, other); !errors.As(err, &review) || review.reason != "ROUTE_IDENTITY_MISMATCH" {
		t.Fatalf("unrecorded route returned %v", err)
	}

	if client.readCalls != 0 || client.cancelCalls != 0 {
		t.Fatal("unrecorded route must not be queried or cancelled")
	}
}
