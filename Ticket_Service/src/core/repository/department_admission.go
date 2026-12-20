package repository

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"ticket/models"
)

// DepartmentAdmission подтверждает актуальный статус ведомства до новой записи.
type DepartmentAdmission func(context.Context, uuid.UUID) error

type admissionRepository struct {
	*TicketRepoStruct
	check DepartmentAdmission
}

// CreateTicket не открывает транзакцию заявки, пока ведомство не подтвердило приём.
func (r *admissionRepository) CreateTicket(ctx context.Context, in *models.CreateTicketInput) (*models.Ticket, error) {
	if err := r.check(ctx, in.DepartmentID); err != nil {
		return nil, err
	}

	return r.TicketRepoStruct.CreateTicket(ctx, in)
}

// CreateRequest проверяет только новые обращения. Идентификатор принятого внешнего
// обращения продолжает возвращать прежний результат после архивирования ведомства.
func (r *admissionRepository) CreateRequest(ctx context.Context, in *models.CreateRequestInput) (*models.CreateRequestResult, error) {
	err := r.check(ctx, in.DepartmentID)
	if err == nil {
		return r.TicketRepoStruct.CreateRequest(ctx, in)
	}

	if in.ExternalSystemID == nil || in.ExternalID == nil || ctx.Err() != nil {
		return nil, err
	}

	tx, beginErr := beginCommandTx(ctx, r.writePool)
	if beginErr != nil {
		return nil, fmt.Errorf("look up accepted external request: %w", beginErr)
	}
	defer rollbackTx(ctx, tx)

	accepted, found, lookupErr := r.findExternalRequest(ctx, tx, in.DepartmentID, *in.ExternalSystemID, *in.ExternalID)
	if lookupErr != nil {
		return nil, fmt.Errorf("look up accepted external request: %w", lookupErr)
	}
	if found {
		return accepted, nil
	}

	return nil, err
}
