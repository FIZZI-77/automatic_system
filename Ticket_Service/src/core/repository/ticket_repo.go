package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"ticket/models"
)

type TicketRepoStruct struct {
	writePool *pgxpool.Pool
	readPool  *pgxpool.Pool
}

// NewTicketRepository создаёт хранилище заявок с раздельными пулами чтения и записи.
// При nil readPool использует writePool для обоих видов запросов.
func NewTicketRepository(writePool *pgxpool.Pool, readPool *pgxpool.Pool) *TicketRepoStruct {

	if readPool == nil {
		readPool = writePool
	}

	return &TicketRepoStruct{
		writePool: writePool,
		readPool:  readPool,
	}
}

var ErrNotFound = models.ErrNotFound

type ticketCreatedEventPayload struct {
	EventID          string              `json:"event_id"`
	EventType        string              `json:"event_type"`
	TicketID         string              `json:"ticket_id"`
	DepartmentID     string              `json:"department_id"`
	CategoryID       string              `json:"category_id"`
	Title            string              `json:"title"`
	UserID           string              `json:"user_id"`
	ActorID          *uuid.UUID          `json:"actor_id,omitempty"`
	Priority         string              `json:"priority"`
	Status           string              `json:"status"`
	Address          string              `json:"address"`
	Latitude         float64             `json:"latitude"`
	Longitude        float64             `json:"longitude"`
	AssetID          *string             `json:"asset_id,omitempty"`
	CreatedAt        time.Time           `json:"created_at"`
	TicketType       string              `json:"ticket_type"`
	IncidentID       *string             `json:"incident_id,omitempty"`
	FromRequest      bool                `json:"incident_created_from_request,omitempty"`
	OccurredAt       time.Time           `json:"occurred_at"`
	AggregateID      uuid.UUID           `json:"aggregate_id"`
	DispatchRequired bool                `json:"dispatch_required"`
	DispatchKind     models.DispatchKind `json:"dispatch_kind,omitempty"`
}

// CreateTicket создаёт заявку NEW в активной категории вместе с историей и outbox
// в одной транзакции. Отсутствующая категория даёт ErrNotFound, неактивная — ErrCategoryInactive.
func (t *TicketRepoStruct) CreateTicket(ctx context.Context, in *models.CreateTicketInput) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: CreateTicket(): begin tx: %w", err)
	}

	defer rollbackTx(ctx, tx)

	ticket, err := t.createTicket(ctx, tx, in)

	if err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: CreateTicket(): commit: %w", err)
	}

	return ticket, nil
}

// createTicket проверяет активность категории и сохраняет заявку NEW, начальную
// историю и событие создания через q. Управление транзакцией остаётся у вызывающего кода.
func (t *TicketRepoStruct) createTicket(ctx context.Context, q Querier, in *models.CreateTicketInput) (*models.Ticket, error) {
	categoryActive, err := t.isCategoryActive(ctx, q, in.CategoryID)

	if err != nil {
		return nil, fmt.Errorf("repository: CreateTicket(): check category: %w", err)
	}

	if !categoryActive {
		return nil, fmt.Errorf("repository: CreateTicket(): %w", models.ErrCategoryInactive)
	}

	ticketID := uuid.New()
	now := time.Now().UTC()

	ticket, err := t.insertTicket(ctx, q, ticketID, now, in)

	if err != nil {
		return nil, fmt.Errorf("repository: CreateTicket(): insert ticket: %w", err)
	}

	comment := "Ticket created"

	if err = t.insertTicketStatusHistory(
		ctx,
		q,
		ticket.ID,
		ticket.DepartmentID,
		nil,
		models.TicketStatusNew,
		in.ActorUserID,
		&comment,
	); err != nil {
		return nil, fmt.Errorf("repository: CreateTicket(): insert status history: %w", err)
	}

	if err = t.insertTicketCreatedOutboxEvent(ctx, q, ticket, false, in.ActorUserID); err != nil {
		return nil, fmt.Errorf("repository: CreateTicket(): insert outbox event: %w", err)
	}

	return ticket, nil
}

// GetTicketByID читает актуальную неархивную заявку со связями из primary.
// Точечное чтение используется для авторизации и подтверждения межсервисных переходов.
// Если записи нет или она архивная, возвращает ошибку, оборачивающую ErrNotFound.
func (t *TicketRepoStruct) GetTicketByID(ctx context.Context, ticketID uuid.UUID) (*models.Ticket, error) {
	const query = `
		SELECT ` + ticketWithRelationColumns + `
		FROM tickets
		WHERE id = $1 AND status <> 'ARCHIVED'
	`

	row := t.writePool.QueryRow(ctx, query, ticketID)

	ticket, err := scanTicketWithRelation(row)

	if err != nil {
		return nil, fmt.Errorf("repository: GetTicketByID(): %w", err)
	}

	return ticket, nil
}

// ListTickets возвращает страницу неархивных заявок по фильтрам и отдельный общий
// счётчик. Неизвестные поле и направление заменяются на created_at и DESC соответственно;
// Limit и Offset не нормализуются.
func (t *TicketRepoStruct) ListTickets(ctx context.Context, in *models.ListTicketsInput) ([]*models.Ticket, int64, error) {
	conn, err := t.readPool.Acquire(ctx)

	if err != nil {
		return nil, 0, fmt.Errorf("repository: ListTickets(): acquire connection: %w", err)
	}

	defer conn.Release()

	whereParts := []string{"status <> 'ARCHIVED'"}
	args := make([]any, 0)

	addWhere := func(condition string, value any) {
		args = append(args, value)
		whereParts = append(whereParts, fmt.Sprintf(condition, len(args)))
	}

	if in.DepartmentID != nil {
		addWhere("department_id = $%d", *in.DepartmentID)
	}

	if in.UserID != nil {
		addWhere("user_id = $%d", *in.UserID)
	}

	if in.BrigadeID != nil {
		addWhere("brigade_id = $%d", *in.BrigadeID)
	}

	if in.CategoryID != nil {
		addWhere("category_id = $%d", *in.CategoryID)
	}

	if in.Status != nil {
		addWhere("status = $%d", string(*in.Status))
	}

	if in.Priority != nil {
		addWhere("priority = $%d", string(*in.Priority))
	}

	if in.CreatedFrom != nil {
		addWhere("created_at >= $%d", *in.CreatedFrom)
	}

	if in.CreatedTo != nil {
		addWhere("created_at <= $%d", *in.CreatedTo)
	}

	whereSQL := ""

	if len(whereParts) > 0 {
		whereSQL = "WHERE " + strings.Join(whereParts, " AND ")
	}

	countQuery := fmt.Sprintf(`
		SELECT COUNT(*)
		FROM tickets
		%s
	`, whereSQL)

	var total int64

	if err := conn.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("repository: ListTickets(): count: %w", err)
	}

	sortBy := ticketSortColumn(in.SortBy)
	sortOrder := ticketSortOrder(in.SortOrder)

	args = append(args, in.Limit, in.Offset)
	limitArg := len(args) - 1
	offsetArg := len(args)

	listQuery := fmt.Sprintf(`
		SELECT `+ticketWithRelationColumns+`
		FROM tickets
		%s
		ORDER BY %s %s, id %s, department_id %s
		LIMIT $%d OFFSET $%d
	`, whereSQL, sortBy, sortOrder, sortOrder, sortOrder, limitArg, offsetArg)

	rows, err := conn.Query(ctx, listQuery, args...)

	if err != nil {
		return nil, 0, fmt.Errorf("repository: ListTickets(): query: %w", err)
	}

	defer rows.Close()

	tickets := make([]*models.Ticket, 0)

	for rows.Next() {
		ticket, err := scanTicketWithRelation(rows)

		if err != nil {
			return nil, 0, fmt.Errorf("repository: ListTickets(): scan: %w", err)
		}

		tickets = append(tickets, ticket)
	}

	if err = rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("repository: ListTickets(): rows: %w", err)
	}

	return tickets, total, nil
}

// UpdateTicket транзакционно обновляет переданные поля нетерминальной заявки
// с проверкой прав автора и записывает снимок результата в outbox.
func (t *TicketRepoStruct) UpdateTicket(ctx context.Context, in *models.UpdateTicketInput) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: UpdateTicket(): begin tx: %w", err)
	}

	defer rollbackTxOnCancel(ctx, tx)()

	ticket, err := t.updateTicket(ctx, tx, in)

	if err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: UpdateTicket(): commit: %w", err)
	}

	return ticket, nil
}

// updateTicket блокирует заявку и обновляет ненулевые поля через q вместе с outbox.
// Допускает автора, привилегированную роль или работника назначенной бригады в IN_PROGRESS;
// требует ненулевой UpdatedBy, отклоняет DONE и CANCELED, меняет координаты только парой.
func (t *TicketRepoStruct) updateTicket(ctx context.Context, q Querier, in *models.UpdateTicketInput) (*models.Ticket, error) {
	setParts := make([]string, 0)
	args := make([]any, 0)

	addSet := func(column string, value any) {
		args = append(args, value)
		setParts = append(setParts, fmt.Sprintf("%s = $%d", column, len(args)))
	}

	if in.Title != nil {
		addSet("title", *in.Title)
	}

	if in.Description != nil {
		addSet("description", *in.Description)
	}

	if in.CategoryID != nil {
		categoryActive, err := t.isCategoryActive(ctx, q, *in.CategoryID)

		if err != nil {
			return nil, fmt.Errorf("repository: UpdateTicket(): check category: %w", err)
		}

		if !categoryActive {
			return nil, fmt.Errorf("repository: UpdateTicket(): %w", models.ErrCategoryInactive)
		}

		addSet("category_id", *in.CategoryID)
	}

	if in.Priority != nil {
		addSet("priority", string(*in.Priority))
	}

	if in.Address != nil {
		addSet("address", *in.Address)
	}

	if in.Latitude != nil && in.Longitude != nil {
		addSet("latitude", *in.Latitude)
		addSet("longitude", *in.Longitude)
	}

	if in.AssetID != nil {
		addSet("asset_id", *in.AssetID)
	}

	currentTicket, err := t.getTicketByIDForUpdate(ctx, q, in.TicketID)

	if err != nil {
		return nil, fmt.Errorf("repository: UpdateTicket(): get ticket: %w", err)
	}

	workerRole := false
	for _, role := range in.ActorRoles {

		if role == "worker" {
			workerRole = true
			break
		}

	}
	workerOwnsTicket := workerRole && in.ActorBrigadeID != nil && currentTicket.BrigadeID != nil && *currentTicket.BrigadeID == *in.ActorBrigadeID && currentTicket.Status == models.TicketStatusInProgress

	if !hasPrivilegedRole(in.ActorRoles) && !workerOwnsTicket && currentTicket.UserID != *in.UpdatedBy {
		return nil, fmt.Errorf("repository: UpdateTicket(): %w", models.ErrPermissionDenied)
	}

	if currentTicket.Status == models.TicketStatusDone || currentTicket.Status == models.TicketStatusCanceled {
		return nil, fmt.Errorf("repository: UpdateTicket(): %w", models.ErrTicketTerminalState)
	}

	if err := validateDestinationChange(currentTicket, in); err != nil {
		return nil, err
	}

	addSet("updated_at", time.Now().UTC())

	args = append(args, currentTicket.DepartmentID)
	departmentIDArg := len(args)

	args = append(args, in.TicketID)
	ticketIDArg := len(args)

	query := fmt.Sprintf(`
		UPDATE tickets
		SET %s
		WHERE department_id = $%d
		  AND id = $%d
		  AND status NOT IN ('DONE', 'CANCELED')
		RETURNING
			`+ticketWithRelationColumns+`
	`, strings.Join(setParts, ", "), departmentIDArg, ticketIDArg)

	row := q.QueryRow(ctx, query, args...)

	ticket, err := scanTicketWithRelation(row)

	if err != nil {
		return nil, fmt.Errorf("repository: UpdateTicket(): update ticket: %w", err)
	}

	if err = t.publishTicketTransition(ctx, q, ticket, "ticket.updated", in.UpdatedBy); err != nil {
		return nil, fmt.Errorf("repository: UpdateTicket(): insert outbox event: %w", err)
	}

	return ticket, nil
}

// validateDestinationChange не позволяет адресу и точке незаметно разойтись.
// После назначения изменение цели требует отдельного согласованного переназначения.
func validateDestinationChange(ticket *models.Ticket, in *models.UpdateTicketInput) error {
	addressChanged := in.Address != nil && *in.Address != ticket.Address
	pointProvided := in.Latitude != nil && in.Longitude != nil
	pointChanged := pointProvided && (*in.Latitude != ticket.Latitude || *in.Longitude != ticket.Longitude)

	if addressChanged && !pointProvided {
		return fmt.Errorf("%w: changing the address requires both coordinates", models.ErrValidation)
	}

	if (addressChanged || pointChanged) && (ticket.Status == models.TicketStatusAssigned || ticket.Status == models.TicketStatusInProgress) {
		return fmt.Errorf("%w: destination cannot change during an assigned trip", models.ErrInvalidStatusTransition)
	}

	return nil
}

// ChangeTicketStatus транзакционно применяет разрешённый переход статуса,
// сохраняет историю и outbox, согласуя завершение заявки с её инцидентом.
func (t *TicketRepoStruct) ChangeTicketStatus(ctx context.Context, in *models.ChangeTicketStatusInput) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): begin tx: %w", err)
	}

	defer rollbackTxOnCancel(ctx, tx)()

	if err = lockRequestRelation(ctx, tx, in.TicketID); err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): lock ticket: %w", err)
	}

	if err = t.lockWorkflowIncident(ctx, tx, in.TicketID); err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): lock incident: %w", err)
	}
	ticket, err := t.changeTicketStatus(ctx, tx, in)

	if err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): commit: %w", err)
	}

	return ticket, nil
}

// changeTicketStatus использует те же команды завершения и отмены, что и отдельные
// ручки: одна история, одна отметка времени и одно событие на переход.
// Назначение требует ID бригады и выполняется только через AssignBrigade.
func (t *TicketRepoStruct) changeTicketStatus(ctx context.Context, q Querier, in *models.ChangeTicketStatusInput) (*models.Ticket, error) {
	switch in.NewStatus {
	case models.TicketStatusDone:
		return t.completeTicket(ctx, q, &models.CompleteTicketInput{
			TicketID:    in.TicketID,
			CompletedBy: in.ChangedBy,
			Comment:     in.Comment,
		})

	case models.TicketStatusCanceled:
		if in.Comment == nil || strings.TrimSpace(*in.Comment) == "" {
			return nil, fmt.Errorf("%w: cancellation requires a reason", models.ErrValidation)
		}

		return t.cancelTicket(ctx, q, &models.CancelTicketInput{
			TicketID:   in.TicketID,
			CanceledBy: in.ChangedBy,
			Reason:     strings.TrimSpace(*in.Comment),
		})
	}

	current, err := t.getTicketByIDForUpdate(ctx, q, in.TicketID)
	if err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): get ticket: %w", err)
	}

	if err := validateStatusTransition(current.Status, in.NewStatus); err != nil {
		return nil, err
	}

	if in.NewStatus != models.TicketStatusInProgress || current.BrigadeID == nil ||
		current.DispatchKind == models.DispatchReport || current.DispatchKind == models.DispatchSummary {
		return nil, models.ErrInvalidStatusTransition
	}

	const query = `
		UPDATE tickets
		SET status = 'IN_PROGRESS', updated_at = now()
		WHERE department_id = $1 AND id = $2 AND status = 'ASSIGNED'
		RETURNING ` + ticketWithRelationColumns

	ticket, err := scanTicketWithRelation(q.QueryRow(ctx, query, current.DepartmentID, current.ID))
	if err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): start work: %w", err)
	}

	if err := t.insertTicketStatusHistory(ctx, q, ticket.ID, ticket.DepartmentID, &current.Status, ticket.Status, &in.ChangedBy, in.Comment); err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): insert history: %w", err)
	}

	if err := t.publishTicketTransition(ctx, q, ticket, "ticket.status_changed", &in.ChangedBy); err != nil {
		return nil, fmt.Errorf("repository: ChangeTicketStatus(): insert outbox event: %w", err)
	}

	return ticket, nil
}

// AssignBrigade транзакционно назначает свободную бригаду, переводит заявку
// в ASSIGNED и записывает историю и событие назначения.
func (t *TicketRepoStruct) AssignBrigade(ctx context.Context, in *models.AssignBrigadeInput) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): begin tx: %w", err)
	}

	defer rollbackTxOnCancel(ctx, tx)()

	ticket, err := t.assignBrigade(ctx, tx, in)

	if err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): commit: %w", err)
	}

	return ticket, nil
}

// assignBrigade блокирует заявку и назначения бригады через q, проверяет переход
// в ASSIGNED и отсутствие у бригады другой заявки ASSIGNED или IN_PROGRESS.
// Сохраняет назначение, историю и outbox; занятая бригада даёт ErrBrigadeBusy.
func (t *TicketRepoStruct) assignBrigade(ctx context.Context, q Querier, in *models.AssignBrigadeInput) (*models.Ticket, error) {
	oldTicket, err := t.getTicketByIDForUpdate(ctx, q, in.TicketID)

	if err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): get ticket: %w", err)
	}

	if oldTicket.DispatchKind == models.DispatchReport || oldTicket.DispatchKind == models.DispatchSummary {
		return nil, models.ErrInvalidStatusTransition
	}
	if err = validateStatusTransition(oldTicket.Status, models.TicketStatusAssigned); err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): %w", err)
	}

	// Блокировка бригады сериализует назначения разных заявок одной бригаде;
	// одной блокировки строки заявки для этого недостаточно.
	if _, err = q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1::text))`, in.BrigadeID); err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): lock brigade: %w", err)
	}

	var brigadeBusy bool
	const brigadeBusyQuery = `
		SELECT EXISTS (
			SELECT 1
			FROM tickets
			WHERE brigade_id = $1
			  AND id <> $2
			  AND status IN ('ASSIGNED', 'IN_PROGRESS')
		)
	`

	if err = q.QueryRow(ctx, brigadeBusyQuery, in.BrigadeID, in.TicketID).Scan(&brigadeBusy); err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): check active ticket: %w", err)
	}

	if brigadeBusy {
		return nil, fmt.Errorf("repository: AssignBrigade(): %w", models.ErrBrigadeBusy)
	}

	const query = `
		UPDATE tickets
		SET brigade_id = $1,
		    status = $2,
		    assigned_at = now(),
		    updated_at = now()
		WHERE department_id = $3
		  AND id = $4
		  AND status NOT IN ('DONE', 'CANCELED')
		RETURNING
			` + ticketWithRelationColumns + `
	`

	row := q.QueryRow(
		ctx,
		query,
		in.BrigadeID,
		string(models.TicketStatusAssigned),
		oldTicket.DepartmentID,
		in.TicketID,
	)

	ticket, err := scanTicketWithRelation(row)

	if err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): update ticket: %w", err)
	}

	if err = t.insertTicketStatusHistory(ctx, q, ticket.ID, ticket.DepartmentID, &oldTicket.Status, models.TicketStatusAssigned, &in.AssignedBy, in.Comment); err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): insert status history: %w", err)
	}

	if err = t.publishTicketTransition(ctx, q, ticket, "ticket.assigned", &in.AssignedBy); err != nil {
		return nil, fmt.Errorf("repository: AssignBrigade(): insert outbox event: %w", err)
	}

	return ticket, nil
}

// CancelTicket транзакционно отменяет заявку с фиксацией времени, причины,
// истории и outbox. Составной инцидент можно отменить после остановки всех его работ.
func (t *TicketRepoStruct) CancelTicket(ctx context.Context, in *models.CancelTicketInput) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): begin tx: %w", err)
	}

	defer rollbackTxOnCancel(ctx, tx)()

	if err = lockRequestRelation(ctx, tx, in.TicketID); err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): lock ticket: %w", err)
	}

	if err = t.lockWorkflowIncident(ctx, tx, in.TicketID); err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): lock incident: %w", err)
	}
	ticket, err := t.cancelTicket(ctx, tx, in)

	if err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): commit: %w", err)
	}

	return ticket, nil
}

// cancelTicket блокирует заявку, проверяет переход в CANCELED и завершённость частей
// инцидента, затем сохраняет отмену с историей и событием через q.
func (t *TicketRepoStruct) cancelTicket(ctx context.Context, q Querier, in *models.CancelTicketInput) (*models.Ticket, error) {
	oldTicket, err := t.getTicketByIDForUpdate(ctx, q, in.TicketID)

	if err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): get ticket: %w", err)
	}

	if err = validateStatusTransition(oldTicket.Status, models.TicketStatusCanceled); err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): %w", err)
	}

	if oldTicket.Type == models.TicketTypeIncident {

		if err = lockIncidentAggregations(ctx, q, oldTicket.ID); err != nil {
			return nil, fmt.Errorf("repository: CancelTicket(): lock incident: %w", err)
		}

		if err = t.ensureIncidentMayCancel(ctx, q, oldTicket); err != nil {
			return nil, fmt.Errorf("repository: CancelTicket(): %w", err)
		}

	}

	const query = `
		UPDATE tickets
		SET status = $1,
		    canceled_at = now(),
		    updated_at = now()
		WHERE department_id = $2
		  AND id = $3
		  AND status NOT IN ('DONE', 'CANCELED')
		RETURNING
			` + ticketWithRelationColumns + `
	`

	row := q.QueryRow(ctx, query, string(models.TicketStatusCanceled), oldTicket.DepartmentID, in.TicketID)

	ticket, err := scanTicketWithRelation(row)

	if err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): update ticket: %w", err)
	}

	if err = t.insertTicketStatusHistory(ctx, q, ticket.ID, ticket.DepartmentID, &oldTicket.Status, models.TicketStatusCanceled, &in.CanceledBy, &in.Reason); err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): insert status history: %w", err)
	}

	if err = t.publishTicketTransition(ctx, q, ticket, "ticket.canceled", &in.CanceledBy); err != nil {
		return nil, fmt.Errorf("repository: CancelTicket(): insert outbox event: %w", err)
	}

	if err = t.settleIncidentReports(ctx, q, ticket, in.CanceledBy); err != nil {
		return nil, fmt.Errorf("settle incident reports: %w", err)
	}

	return ticket, nil
}

// CompleteTicket транзакционно переводит заявку в DONE, сохраняя историю и outbox.
// Проверяет завершённость частей инцидента и пересчитывает его при завершении обращения.
func (t *TicketRepoStruct) CompleteTicket(ctx context.Context, in *models.CompleteTicketInput) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): begin tx: %w", err)
	}

	defer rollbackTxOnCancel(ctx, tx)()

	if err = lockRequestRelation(ctx, tx, in.TicketID); err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): lock ticket: %w", err)
	}

	if err = t.lockWorkflowIncident(ctx, tx, in.TicketID); err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): lock incident: %w", err)
	}
	ticket, err := t.completeTicket(ctx, tx, in)

	if err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): commit: %w", err)
	}

	return ticket, nil
}

// completeTicket блокирует заявку, проверяет допустимость DONE и завершённость
// частей инцидента, сохраняет время завершения, историю и outbox через q.
// Завершение связанного обращения также может завершить его инцидент.
func (t *TicketRepoStruct) completeTicket(ctx context.Context, q Querier, in *models.CompleteTicketInput) (*models.Ticket, error) {
	oldTicket, err := t.getTicketByIDForUpdate(ctx, q, in.TicketID)

	if err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): get ticket: %w", err)
	}

	if oldTicket.DispatchKind == models.DispatchReport {
		return nil, models.ErrInvalidStatusTransition
	}
	if err = validateStatusTransition(oldTicket.Status, models.TicketStatusDone); err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): %w", err)
	}

	if oldTicket.Type == models.TicketTypeIncident {

		if err = lockIncidentAggregations(ctx, q, oldTicket.ID); err != nil {
			return nil, fmt.Errorf("repository: CompleteTicket(): lock incident: %w", err)
		}

		if err = t.ensureIncidentPartsComplete(ctx, q, oldTicket.ID); err != nil {
			return nil, fmt.Errorf("repository: CompleteTicket(): %w", err)
		}

	}

	if oldTicket.Type == models.TicketTypeRequest && oldTicket.IncidentID != nil {

		if err = lockIncidentAggregations(ctx, q, *oldTicket.IncidentID); err != nil {
			return nil, fmt.Errorf("repository: CompleteTicket(): lock incident: %w", err)
		}

	}

	const query = `
		UPDATE tickets
		SET status = $1,
		    completed_at = now(),
		    updated_at = now()
		WHERE department_id = $2
		  AND id = $3
		  AND status NOT IN ('DONE', 'CANCELED')
		RETURNING
			` + ticketWithRelationColumns + `
	`

	row := q.QueryRow(ctx, query, string(models.TicketStatusDone), oldTicket.DepartmentID, in.TicketID)

	ticket, err := scanTicketWithRelation(row)

	if err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): update ticket: %w", err)
	}

	if err = t.insertTicketStatusHistory(ctx, q, ticket.ID, ticket.DepartmentID, &oldTicket.Status, models.TicketStatusDone, &in.CompletedBy, in.Comment); err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): insert status history: %w", err)
	}

	if err = t.publishTicketTransition(ctx, q, ticket, "ticket.completed", &in.CompletedBy); err != nil {
		return nil, fmt.Errorf("repository: CompleteTicket(): insert outbox event: %w", err)
	}

	if err = t.settleIncidentReports(ctx, q, ticket, in.CompletedBy); err != nil {
		return nil, fmt.Errorf("settle incident reports: %w", err)
	}

	if ticket.Type == models.TicketTypeRequest && ticket.IncidentID != nil {

		if err = t.reconcileIncidentCompletion(ctx, q, *ticket.IncidentID, in.CompletedBy); err != nil {
			return nil, fmt.Errorf("repository: CompleteTicket(): reconcile incident: %w", err)
		}

	}

	return ticket, nil
}

// GetTicketStatusHistory возвращает страницу истории заявки от старых изменений
// к новым и отдельный общий счётчик. Существование заявки не проверяет.
func (t *TicketRepoStruct) GetTicketStatusHistory(ctx context.Context, in *models.GetTicketStatusHistoryInput) ([]*models.TicketStatusHistory, int64, error) {
	const countQuery = `
		SELECT COUNT(*)
		FROM ticket_status_history
		WHERE ticket_id = $1
	`

	var total int64

	if err := t.readPool.QueryRow(ctx, countQuery, in.TicketID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("repository: GetTicketStatusHistory(): count: %w", err)
	}

	const listQuery = `
		SELECT
			id,
			ticket_id,
			old_status,
			new_status,
			changed_by,
			comment,
			created_at
		FROM ticket_status_history
		WHERE ticket_id = $1
		ORDER BY created_at ASC
		LIMIT $2 OFFSET $3
	`

	rows, err := t.readPool.Query(ctx, listQuery, in.TicketID, in.Limit, in.Offset)

	if err != nil {
		return nil, 0, fmt.Errorf("repository: GetTicketStatusHistory(): query: %w", err)
	}

	defer rows.Close()

	history := make([]*models.TicketStatusHistory, 0)

	for rows.Next() {
		item, err := scanTicketStatusHistory(rows)

		if err != nil {
			return nil, 0, fmt.Errorf("repository: GetTicketStatusHistory(): scan: %w", err)
		}

		history = append(history, item)
	}

	if err = rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("repository: GetTicketStatusHistory(): rows: %w", err)
	}

	return history, total, nil
}

// isCategoryActive читает признак активности категории через exec.
// Отсутствующая категория возвращает ErrNotFound, существующая неактивная — false, nil.
func (t *TicketRepoStruct) isCategoryActive(ctx context.Context, exec Querier, categoryID uuid.UUID) (bool, error) {
	const query = `
		SELECT is_active
		FROM ticket_categories
		WHERE id = $1
	`

	var isActive bool

	err := exec.QueryRow(ctx, query, categoryID).Scan(&isActive)

	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}

	if err != nil {
		return false, err
	}

	return isActive, nil
}

// insertTicket вставляет заявку NEW без бригады с заданными ID и временем через exec.
// Возвращаемая модель имеет тип INCIDENT; историю и outbox функция не записывает.
func (t *TicketRepoStruct) insertTicket(
	ctx context.Context,
	exec Querier,
	ticketID uuid.UUID,
	now time.Time,
	in *models.CreateTicketInput,
) (*models.Ticket, error) {
	const query = `
		INSERT INTO tickets (
			id,
			department_id,
			category_id,
			user_id,
			brigade_id,
			title,
			description,
			status,
			priority,
			address,
			latitude,
			longitude,
			created_at,
			updated_at,
			assigned_at,
			completed_at,
			canceled_at,
			asset_id
		)
		VALUES (
			$1, $2, $3, $4, NULL,
			$5, $6, $7, $8,
			$9, $10, $11,
			$12, $13,
			NULL, NULL, NULL, $14
		)
		RETURNING
			id,
			department_id,
			category_id,
			user_id,
			brigade_id,
			title,
			description,
			status,
			priority,
			address,
			latitude,
			longitude,
			created_at,
			updated_at,
			assigned_at,
			completed_at,
			canceled_at,
			asset_id
	`

	row := exec.QueryRow(
		ctx,
		query,
		ticketID,
		in.DepartmentID,
		in.CategoryID,
		in.UserID,
		in.Title,
		in.Description,
		models.TicketStatusNew,
		in.Priority,
		in.Address,
		in.Latitude,
		in.Longitude,
		now,
		now,
		in.AssetID,
	)

	return scanTicket(row)
}

// insertTicketStatusHistory добавляет переход статуса с новым UUID через exec.
// nil oldStatus, changedBy и comment сохраняются как SQL NULL.
func (t *TicketRepoStruct) insertTicketStatusHistory(
	ctx context.Context,
	exec Querier,
	ticketID uuid.UUID,
	departmentID uuid.UUID,
	oldStatus *models.TicketStatus,
	newStatus models.TicketStatus,
	changedBy *uuid.UUID,
	comment *string,
) error {
	const query = `
		INSERT INTO ticket_status_history (
			id,
			department_id,
			ticket_id,
			old_status,
			new_status,
			changed_by,
			comment,
			created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, now())
	`

	var oldStatusValue any

	if oldStatus != nil {
		oldStatusValue = string(*oldStatus)
	}

	var changedByValue any

	if changedBy != nil {
		changedByValue = *changedBy
	}

	var commentValue any

	if comment != nil {
		commentValue = *comment
	}

	_, err := exec.Exec(
		ctx,
		query,
		uuid.New(),
		departmentID,
		ticketID,
		oldStatusValue,
		string(newStatus),
		changedByValue,
		commentValue,
	)

	return err
}

// insertTicketCreatedOutboxEvent сохраняет событие ticket.created в статусе PENDING
// через exec; UUID события совпадает в строке outbox и её JSON-полезной нагрузке.
func (t *TicketRepoStruct) insertTicketCreatedOutboxEvent(ctx context.Context, exec Querier, ticket *models.Ticket, fromRequest bool, actor *uuid.UUID) error {
	eventID := uuid.New()

	payload := ticketCreatedEventPayload{
		EventID:          eventID.String(),
		EventType:        "ticket.created",
		TicketID:         ticket.ID.String(),
		DepartmentID:     ticket.DepartmentID.String(),
		CategoryID:       ticket.CategoryID.String(),
		Title:            ticket.Title,
		UserID:           ticket.UserID.String(),
		Priority:         string(ticket.Priority),
		Status:           string(ticket.Status),
		Address:          ticket.Address,
		Latitude:         ticket.Latitude,
		Longitude:        ticket.Longitude,
		AssetID:          optionalUUIDString(ticket.AssetID),
		CreatedAt:        ticket.CreatedAt,
		OccurredAt:       ticket.CreatedAt,
		AggregateID:      ticket.ID,
		TicketType:       string(ticket.Type),
		IncidentID:       optionalUUIDString(ticket.IncidentID),
		FromRequest:      fromRequest,
		ActorID:          actor,
		DispatchKind:     ticket.DispatchKind,
		DispatchRequired: ticket.DispatchKind.RequiresDispatch(fromRequest),
	}

	payloadBytes, err := json.Marshal(payload)

	if err != nil {
		return err
	}

	const query = `
		INSERT INTO outbox_events (
			id,
			aggregate_type,
			aggregate_id,
			event_type,
			payload,
			status,
			attempts,
			created_at
		)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, 0, now())
	`

	_, err = exec.Exec(
		ctx,
		query,
		eventID,
		"ticket",
		ticket.ID,
		"ticket.created",
		string(payloadBytes),
		"PENDING",
	)

	return err
}

// getTicketByIDForUpdate определяет ведомство заявки и блокирует её строку через exec,
// включая архивные записи. Ошибка первого поиска сохраняет pgx.ErrNoRows;
// отсутствие на втором чтении преобразуется в ErrNotFound.
func (t *TicketRepoStruct) getTicketByIDForUpdate(ctx context.Context, exec Querier, ticketID uuid.UUID) (*models.Ticket, error) {
	const departmentQuery = `
		SELECT department_id
		FROM tickets
		WHERE id = $1
	`

	var departmentID uuid.UUID

	if err := exec.QueryRow(ctx, departmentQuery, ticketID).Scan(&departmentID); err != nil {
		return nil, err
	}

	const query = `
		SELECT
			` + ticketWithRelationColumns + `
		FROM tickets
		WHERE department_id = $1 AND id = $2
		FOR UPDATE
	`

	row := exec.QueryRow(ctx, query, departmentID, ticketID)

	ticket, err := scanTicketWithRelation(row)

	if err != nil {
		return nil, err
	}

	return ticket, nil
}

// ticketTransition оставляет снимок заявки плоским для существующих потребителей.
// Автор сообщения (UserID) и исполнитель перехода — не одно и то же.
type ticketTransition struct {
	*models.Ticket
	ActorID     *uuid.UUID `json:"actor_id,omitempty"`
	AggregateID uuid.UUID  `json:"aggregate_id"`
	OccurredAt  time.Time  `json:"occurred_at"`
}

// publishTicketTransition записывает бизнес-время из БД, а не время доставки Kafka.
func (t *TicketRepoStruct) publishTicketTransition(ctx context.Context, q Querier, ticket *models.Ticket, eventType string, actor *uuid.UUID) error {
	event := ticketTransition{
		Ticket:      ticket,
		ActorID:     actor,
		AggregateID: ticket.ID,
		OccurredAt:  ticket.UpdatedAt,
	}

	return t.insertOutboxEvent(ctx, q, "ticket", ticket.ID, eventType, event)
}

// insertOutboxEvent сериализует payload в JSON и сохраняет событие с новым UUID,
// статусом PENDING и нулём попыток через exec. Возвращает ошибку JSON или базы.
func (t *TicketRepoStruct) insertOutboxEvent(
	ctx context.Context,
	exec Querier,
	aggregateType string,
	aggregateID uuid.UUID,
	eventType string,
	payload any,
) error {
	eventID := uuid.New()

	payloadBytes, err := json.Marshal(payload)

	if err != nil {
		return err
	}

	const query = `
		INSERT INTO outbox_events (
			id,
			aggregate_type,
			aggregate_id,
			event_type,
			payload,
			status,
			attempts,
			created_at
		)
		VALUES ($1, $2, $3, $4, $5::jsonb, 'PENDING', 0, now())
	`

	_, err = exec.Exec(
		ctx,
		query,
		eventID,
		aggregateType,
		aggregateID,
		eventType,
		string(payloadBytes),
	)

	return err
}

type scanner interface {
	// Scan переносит значения текущей строки в dest и возвращает ошибку чтения или преобразования.
	Scan(dest ...any) error
}

// optionalUUIDString возвращает строковое представление UUID либо nil для nil v.
func optionalUUIDString(v *uuid.UUID) *string {

	if v == nil {
		return nil
	}

	s := v.String()
	return &s
}

// scanTicket читает основные поля заявки, восстанавливает необязательные значения
// и задаёт тип INCIDENT. pgx.ErrNoRows преобразует в ErrNotFound.
func scanTicket(s scanner) (*models.Ticket, error) {
	ticket := models.Ticket{
		Type: models.TicketTypeIncident,
	}

	var brigadeID sql.NullString
	var assignedAt sql.NullTime
	var completedAt sql.NullTime
	var canceledAt sql.NullTime
	var assetID sql.NullString

	err := s.Scan(
		&ticket.ID,
		&ticket.DepartmentID,
		&ticket.CategoryID,
		&ticket.UserID,
		&brigadeID,
		&ticket.Title,
		&ticket.Description,
		&ticket.Status,
		&ticket.Priority,
		&ticket.Address,
		&ticket.Latitude,
		&ticket.Longitude,
		&ticket.CreatedAt,
		&ticket.UpdatedAt,
		&assignedAt,
		&completedAt,
		&canceledAt,
		&assetID,
	)

	if err != nil {

		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}

		return nil, err
	}

	if brigadeID.Valid {
		parsedBrigadeID, err := uuid.Parse(brigadeID.String)

		if err != nil {
			return nil, fmt.Errorf("invalid brigade_id uuid: %w", err)
		}

		ticket.BrigadeID = &parsedBrigadeID
	}

	if assetID.Valid {
		parsed, e := uuid.Parse(assetID.String)

		if e != nil {
			return nil, e
		}

		ticket.AssetID = &parsed
	}

	if assignedAt.Valid {
		ticket.AssignedAt = &assignedAt.Time
	}

	if completedAt.Valid {
		ticket.CompletedAt = &completedAt.Time
	}

	if canceledAt.Valid {
		ticket.CanceledAt = &canceledAt.Time
	}

	return &ticket, nil
}

// scanTicketStatusHistory читает запись истории с необязательными прежним статусом,
// автором и комментарием. Возвращает ErrNotFound при pgx.ErrNoRows и ошибку неверного UUID автора.
func scanTicketStatusHistory(s scanner) (*models.TicketStatusHistory, error) {
	var item models.TicketStatusHistory

	var oldStatus sql.NullString
	var changedBy sql.NullString
	var comment sql.NullString

	err := s.Scan(
		&item.ID,
		&item.TicketID,
		&oldStatus,
		&item.NewStatus,
		&changedBy,
		&comment,
		&item.CreatedAt,
	)

	if err != nil {

		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}

		return nil, err
	}

	if oldStatus.Valid {
		status := models.TicketStatus(oldStatus.String)
		item.OldStatus = &status
	}

	if changedBy.Valid {
		parsedChangedBy, err := uuid.Parse(changedBy.String)

		if err != nil {
			return nil, fmt.Errorf("invalid changed_by uuid: %w", err)
		}

		item.ChangedBy = &parsedChangedBy
	}

	if comment.Valid {
		item.Comment = &comment.String
	}

	return &item, nil
}

// validateStatusTransition разрешает NEW → ASSIGNED → IN_PROGRESS → DONE и отмену
// из любого из этих нетерминальных статусов. Повтор статуса и прочие переходы дают
// ErrInvalidStatusTransition; выход из DONE или CANCELED — ErrTicketTerminalState.
func validateStatusTransition(from models.TicketStatus, to models.TicketStatus) error {

	if from == to {
		return fmt.Errorf("%w: new status must be different from current status", models.ErrInvalidStatusTransition)
	}

	if from == models.TicketStatusDone {
		return fmt.Errorf("%w: ticket is already done", models.ErrTicketTerminalState)
	}

	if from == models.TicketStatusCanceled {
		return fmt.Errorf("%w: ticket is already canceled", models.ErrTicketTerminalState)
	}

	allowedTransitions := map[models.TicketStatus][]models.TicketStatus{
		models.TicketStatusNew: {
			models.TicketStatusAssigned,
			models.TicketStatusCanceled,
		},
		models.TicketStatusAssigned: {
			models.TicketStatusInProgress,
			models.TicketStatusCanceled,
		},
		models.TicketStatusInProgress: {
			models.TicketStatusDone,
			models.TicketStatusCanceled,
		},
	}

	nextStatuses, ok := allowedTransitions[from]

	if !ok {
		return fmt.Errorf("%w: invalid current status", models.ErrInvalidStatusTransition)
	}

	for _, allowedStatus := range nextStatuses {

		if allowedStatus == to {
			return nil
		}

	}

	return fmt.Errorf("%w: %s -> %s", models.ErrInvalidStatusTransition, from, to)
}

// hasPrivilegedRole сообщает, содержит ли roles точное значение admin или dispatcher.
func hasPrivilegedRole(roles []string) bool {
	for _, role := range roles {
		switch role {
		case "admin", "dispatcher":
			return true
		}
	}

	return false
}

// ticketSortColumn возвращает SQL-столбец из разрешённого набора сортировок.
// Для неизвестного значения выбирает created_at.
func ticketSortColumn(sortBy models.TicketSortBy) string {
	switch sortBy {
	case models.TicketSortByUpdatedAt:
		return "updated_at"
	case models.TicketSortByPriority:
		return "priority"
	case models.TicketSortByStatus:
		return "status"
	case models.TicketSortByCreatedAt:
		return "created_at"
	default:
		return "created_at"
	}
}

// ticketSortOrder возвращает ASC или DESC; неизвестное направление заменяет на DESC.
func ticketSortOrder(order models.SortOrder) string {
	switch order {
	case models.SortOrderAsc:
		return "ASC"
	case models.SortOrderDesc:
		return "DESC"
	default:
		return "DESC"
	}
}
