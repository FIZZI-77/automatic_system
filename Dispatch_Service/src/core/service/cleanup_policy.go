package service

import (
	"errors"

	"dispatch/models"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// cleanupReviewError обозначает ситуацию, где повтор RPC не докажет владение.
// reason — стабильный код для оператора, без персональных данных из зависимостей.
type cleanupReviewError struct {
	reason string
}

func (e cleanupReviewError) Error() string {
	return e.reason
}

func requireCleanupIdentity(op *models.Operation) error {
	if op.Status == models.StatusConfirming && op.BrigadeID == nil {
		return cleanupReviewError{reason: "CONFIRMING_WITHOUT_BRIGADE"}
	}

	if op.Status == models.StatusConfirming && op.Mode == models.ModeManual && op.RouteID == nil {
		return cleanupReviewError{reason: "MANUAL_CONFIRMING_WITHOUT_ROUTE"}
	}

	hasResources := op.BrigadeID != nil || op.RouteID != nil || op.RouteCleanupID != nil
	if !hasResources && !op.ReleasePending && op.Status != models.StatusReserved {
		return nil
	}

	if op.BrigadeID == nil || *op.BrigadeID == uuid.Nil {
		return cleanupReviewError{reason: "MISSING_BRIGADE_ID"}
	}

	if !op.ReservationOwned {
		return cleanupReviewError{reason: "LEGACY_RESERVATION_OWNER_UNKNOWN"}
	}

	actor := op.RequestedBy
	if op.ReleaseActorID != nil {
		actor = *op.ReleaseActorID
	}

	if op.ID == uuid.Nil || op.TicketID == uuid.Nil || actor == uuid.Nil || op.DepartmentID == nil || *op.DepartmentID == uuid.Nil {
		return cleanupReviewError{reason: "MISSING_COMPENSATION_IDENTITY"}
	}

	return nil
}

func cleanupDisposition(err error) (failure, review string) {
	if err == nil {
		return "", ""
	}

	var manual cleanupReviewError
	if errors.As(err, &manual) {
		return manual.reason, manual.reason
	}

	code := status.Code(err)
	switch code {
	case codes.PermissionDenied, codes.Unauthenticated:
		return code.String(), "COMPENSATION_ACCESS_DENIED"
	default:
		return code.String(), ""
	}
}
