package service

import (
	"context"
	"dispatch/models"
	"dispatch/src/core/repository"
	"errors"
	"testing"
	"time"

	brigadev1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/brigade/v1"
	locationv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/location/v1"
	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// pagedBrigades имитирует стабильный порядок и total реального API Brigade.
type pagedBrigades struct {
	fallbackBrigades
	offsets []int32
}

func (f *pagedBrigades) GetAvailableBrigades(_ context.Context, req *brigadev1.GetAvailableBrigadesRequest, _ ...grpc.CallOption) (*brigadev1.GetAvailableBrigadesResponse, error) {
	f.offsets = append(f.offsets, req.Offset)
	start := int(req.Offset)
	end := min(start+int(req.Limit), len(f.ids))

	page := &brigadev1.GetAvailableBrigadesResponse{Total: int64(len(f.ids))}
	for _, id := range f.ids[start:end] {
		page.Brigades = append(page.Brigades, &brigadev1.Brigade{Id: id.String()})
	}
	return page, nil
}

func TestPreviewFindsFreshBrigadeBeyondFirstThirty(t *testing.T) {
	brigades := &pagedBrigades{}
	for range 31 {
		brigades.ids = append(brigades.ids, uuid.New())
	}
	last := brigades.ids[30]
	svc := &Service{
		log: zap.NewNop(),
		deps: Dependencies{
			Tickets:  &fallbackTickets{ticket: &ticketv1.Ticket{Status: ticketv1.TicketStatus_TICKET_STATUS_NEW}},
			Brigades: brigades,
			Location: &fallbackLocations{locations: map[string]*locationv1.CurrentLocation{
				last.String(): {Position: &locationv1.Position{Latitude: 1}},
			}},
			Routing: &fallbackRouting{err: status.Error(codes.Unavailable, "routing offline")},
		},
	}

	got, err := svc.Preview(t.Context(), &models.RecommendInput{TicketID: uuid.New(), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].BrigadeID != last || got[0].Rank != 1 || got[0].ETASeconds != -1 {
		t.Fatalf("preview = %+v, want last brigade with unknown ETA", got)
	}
	if len(brigades.offsets) != 2 || brigades.offsets[1] != 30 {
		t.Fatalf("offsets = %v, want [0 30]", brigades.offsets)
	}
}

// refusingBrigades различает явный отказ и неоднозначный исход внешнего резерва.
type refusingBrigades struct {
	fallbackBrigades
	first uuid.UUID
	code  codes.Code
	busy  []string
}

func (f *refusingBrigades) SetBrigadeStatus(ctx context.Context, req *brigadev1.SetBrigadeStatusRequest, opts ...grpc.CallOption) (*brigadev1.SetBrigadeStatusResponse, error) {
	if req.GetStatus() == brigadev1.BrigadeStatus_BRIGADE_STATUS_BUSY {
		f.busy = append(f.busy, req.GetBrigadeId())
		if req.GetBrigadeId() == f.first.String() {
			return nil, status.Error(f.code, "busy result")
		}
	}
	return f.fallbackBrigades.SetBrigadeStatus(ctx, req, opts...)
}

func TestAutoDispatchRetriesOnlyDefiniteCandidateRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		code codes.Code
		next bool
	}{
		{"explicit refusal", codes.FailedPrecondition, true},
		{"reply lost", codes.DeadlineExceeded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := recoveryPool(t)
			actor, ticketID, near, far := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			tickets := &fallbackTickets{ticket: &ticketv1.Ticket{
				Id:           ticketID.String(),
				Status:       ticketv1.TicketStatus_TICKET_STATUS_NEW,
				Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
				DepartmentId: uuid.NewString(),
				CategoryId:   uuid.NewString(),
			}}
			brigades := &refusingBrigades{
				fallbackBrigades: fallbackBrigades{ids: []uuid.UUID{near, far}},
				first:            near,
				code:             tc.code,
			}
			svc := &Service{
				log:  zap.NewNop(),
				repo: repository.New(pool, pool),
				ttl:  time.Minute,
				deps: Dependencies{
					Tickets:  tickets,
					Brigades: brigades,
					Location: &fallbackLocations{locations: map[string]*locationv1.CurrentLocation{
						near.String(): {SignalStatus: locationv1.SignalStatus_SIGNAL_STATUS_ONLINE, Position: &locationv1.Position{Latitude: 0.01}},
						far.String():  {SignalStatus: locationv1.SignalStatus_SIGNAL_STATUS_ONLINE, Position: &locationv1.Position{Latitude: 1}},
					}},
					Routing: &fallbackRouting{err: status.Error(codes.Unavailable, "routing offline")},
				},
			}

			ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-actor-user-id", actor.String(), "x-actor-roles", "admin"))
			op, err := svc.AutoDispatch(ctx, &models.AutoInput{TicketID: ticketID, RequestedBy: actor, CandidateLimit: 2})
			if !tc.next {
				if err == nil || tickets.assigned != 0 || len(brigades.busy) != 1 {
					t.Fatalf("ambiguous busy: assigned=%d busy=%v err=%v", tickets.assigned, brigades.busy, err)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}
			if op.BrigadeID == nil || *op.BrigadeID != far || tickets.assigned != 1 || brigades.released != 0 {
				t.Fatalf("after known rejection: operation=%+v assigned=%d released=%d", op, tickets.assigned, brigades.released)
			}
		})
	}
}

func TestExpiredReservationCannotStartConfirm(t *testing.T) {
	pool := recoveryPool(t)
	repo := repository.New(pool, pool)
	ctx := t.Context()
	op, err := repo.Create(ctx, models.CreateOperationInput{
		TicketID:     uuid.New(),
		DepartmentID: uuid.New(),
		CategoryID:   uuid.New(),
		RequestedBy:  uuid.New(),
		Mode:         models.ModeAutomatic,
		TTL:          time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	op, err = repo.SetReserved(ctx, op.ID, uuid.New(), op.Version)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `UPDATE dispatch_operations SET created_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' WHERE id=$1`, op.ID)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := repo.BeginConfirm(ctx, op.ID, uuid.New(), op.Version); !errors.Is(err, models.ErrConflict) {
		t.Fatalf("routed confirm = %v; want conflict", err)
	}
	if _, err := repo.BeginConfirmWithoutRoute(ctx, op.ID, op.Version); !errors.Is(err, models.ErrConflict) {
		t.Fatalf("degraded confirm = %v; want conflict", err)
	}
}

// selectiveBrigades отклоняет ручной выбор до изменения статуса бригады.
type selectiveBrigades struct {
	fallbackBrigades
	rejected uuid.UUID
}

func (f *selectiveBrigades) CheckBrigadeCanHandleTicket(_ context.Context, req *brigadev1.CheckBrigadeCanHandleTicketRequest, _ ...grpc.CallOption) (*brigadev1.CheckBrigadeCanHandleTicketResponse, error) {
	return &brigadev1.CheckBrigadeCanHandleTicketResponse{CanHandle: req.GetBrigadeId() != f.rejected.String()}, nil
}

func TestManualRefusalDoesNotBlockAnotherBrigade(t *testing.T) {
	pool := recoveryPool(t)
	actor, ticketID, first, second := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	svc := &Service{
		repo: repository.New(pool, pool),
		ttl:  time.Minute,
		log:  zap.NewNop(),
		deps: Dependencies{
			Tickets: &fallbackTickets{ticket: &ticketv1.Ticket{
				Id:           ticketID.String(),
				Status:       ticketv1.TicketStatus_TICKET_STATUS_NEW,
				Priority:     ticketv1.TicketPriority_TICKET_PRIORITY_HIGH,
				DepartmentId: uuid.NewString(),
				CategoryId:   uuid.NewString(),
			}},
			Brigades: &selectiveBrigades{rejected: first},
		},
	}

	reserve := func(brigade uuid.UUID) (*models.Operation, error) {
		return svc.Reserve(t.Context(), &models.ReserveInput{
			TicketID:    ticketID,
			BrigadeID:   brigade,
			RequestedBy: actor,
		})
	}
	if _, err := reserve(first); !errors.Is(err, models.ErrConflict) {
		t.Fatalf("first candidate = %v; want business conflict", err)
	}

	op, err := reserve(second)
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != models.StatusReserved || op.BrigadeID == nil || *op.BrigadeID != second {
		t.Fatalf("second reserve = %+v", op)
	}
}

func TestCandidateRefusalClassification(t *testing.T) {
	cases := []struct {
		code           codes.Code
		safeToContinue bool
	}{
		{codes.NotFound, true},
		{codes.FailedPrecondition, true},
		{codes.DeadlineExceeded, false},
		{codes.Unavailable, false},
		{codes.Unknown, false},
		{codes.PermissionDenied, false},
	}
	for _, tc := range cases {
		if got := definiteBrigadeRefusal(status.Error(tc.code, "BUSY")); got != tc.safeToContinue {
			t.Errorf("BUSY %s: allow next = %v; want %v", tc.code, got, tc.safeToContinue)
		}
	}
}
