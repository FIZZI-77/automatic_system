package handler

import (
	"context"
	"testing"

	"ticket/models"
	"ticket/src/core/repository"
	"ticket/src/core/service"

	ticketv1 "github.com/FIZZI-77/automatic-system-contracts/gen/go/ticket/v1"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type progressRepo struct {
	repository.TicketRepository
	rows map[uuid.UUID]*models.Ticket
}

func (r progressRepo) GetTicketByID(_ context.Context, id uuid.UUID) (*models.Ticket, error) {
	if value := r.rows[id]; value != nil {
		return value, nil
	}

	return nil, models.ErrNotFound
}

type headerRecorder struct {
	grpc.ServerTransportStream
	headers metadata.MD
}

func (r *headerRecorder) SetHeader(md metadata.MD) error {
	r.headers = metadata.Join(r.headers, md)
	return nil
}

// Тот же gRPC-метод, которым пользуется Gateway: статус работы в метаданных,
// в теле — исходное сообщение. При отказе нет ни тела, ни метаданных.
func TestGetTicketPublicProgressContract(t *testing.T) {
	owner, report, work := uuid.New(), uuid.New(), uuid.New()
	r := progressRepo{rows: map[uuid.UUID]*models.Ticket{
		report: {
			ID:           report,
			UserID:       owner,
			IncidentID:   &work,
			DispatchKind: models.DispatchReport,
			Status:       models.TicketStatusNew,
		},
		work: {
			ID:          work,
			Type:        models.TicketTypeIncident,
			Status:      models.TicketStatusInProgress,
			Description: "internal record",
		},
	}}

	svc := service.NewService(&repository.Repository{TicketRepository: r}, zap.NewNop())
	h := NewTicketHandler(svc, zap.NewNop())
	req := &ticketv1.GetTicketRequest{TicketId: report.String()}

	for _, user := range []uuid.UUID{owner, uuid.New()} {
		stream := &headerRecorder{}
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-actor-user-id", user.String()))
		ctx = grpc.NewContextWithServerTransportStream(ctx, stream)

		res, err := h.GetTicket(ctx, req)
		field := stream.headers.Get("x-ticket-work-status")

		if user != owner {
			if status.Code(err) != codes.PermissionDenied || res != nil || len(field) != 0 {
				t.Fatalf("unexpected data for another resident: result=%v, headers=%v, err=%v", res, field, err)
			}
			continue
		}

		if err != nil || res.GetTicket().GetId() != report.String() || res.GetTicket().GetStatus() != ticketv1.TicketStatus_TICKET_STATUS_NEW {
			t.Fatalf("own report changed into work: %v, %v", res, err)
		}
		if len(field) != 1 || field[0] != "IN_PROGRESS" {
			t.Fatalf("work progress: %v", field)
		}
	}
}
