package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ticket/models"
)

const ticketWithRelationColumns = `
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
	asset_id,
	ticket_type,
	incident_id,
	external_system_id,
	external_id,
	dispatch_kind
`

// CreateRequest сохраняет обращение и связывает его с подходящим активным инцидентом
// либо создаёт новый инцидент. Записи, история и outbox сохраняются в одной транзакции;
// повтор внешнего идентификатора возвращает существующую пару без новых записей.
func (t *TicketRepoStruct) CreateRequest(
	ctx context.Context,
	in *models.CreateRequestInput,
) (*models.CreateRequestResult, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): begin tx: %w", err)
	}

	defer rollbackTx(ctx, tx)

	if err = t.lockDuplicateScope(ctx, tx, in.DepartmentID, in.CategoryID); err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): lock duplicate scope: %w", err)
	}

	if in.ExternalSystemID != nil && in.ExternalID != nil {
		result, found, findErr := t.findExternalRequest(
			ctx,
			tx,
			in.DepartmentID,
			*in.ExternalSystemID,
			*in.ExternalID,
		)

		if findErr != nil {
			return nil, fmt.Errorf("repository: CreateRequest(): find external request: %w", findErr)
		}

		if found {
			return result, nil
		}

	}

	categoryActive, err := t.isCategoryActive(ctx, tx, in.CategoryID)

	if err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): check category: %w", err)
	}

	if !categoryActive {
		return nil, fmt.Errorf("repository: CreateRequest(): %w", models.ErrCategoryInactive)
	}

	incident, err := t.findDuplicateIncident(ctx, tx, in)

	if err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): find incident: %w", err)
	}

	duplicateMatched := incident != nil
	incidentKind, childKind, err := in.ResolveDispatchKinds(incident)
	if err != nil {
		return nil, err
	}

	if incident == nil {
		incident, err = t.insertRequestTicket(ctx, tx, requestTicketInsert{
			ID:           uuid.New(),
			DepartmentID: in.DepartmentID,
			CategoryID:   in.CategoryID,
			UserID:       in.UserID,
			Type:         models.TicketTypeIncident,
			DispatchKind: incidentKind,
			Title:        in.Title,
			Description:  in.Description,
			Priority:     in.Priority,
			Address:      in.Address,
			Latitude:     in.Latitude,
			Longitude:    in.Longitude,
			AssetID:      in.AssetID,
		})

		if err != nil {
			return nil, fmt.Errorf("repository: CreateRequest(): create incident: %w", err)
		}

		if err = t.recordCreatedTicket(ctx, tx, incident, "Incident created from request", true, in.ActorUserID); err != nil {
			return nil, fmt.Errorf("repository: CreateRequest(): record incident: %w", err)
		}

	}

	request, err := t.insertRequestTicket(ctx, tx, requestTicketInsert{
		ID:               uuid.New(),
		DepartmentID:     in.DepartmentID,
		CategoryID:       in.CategoryID,
		UserID:           in.UserID,
		Type:             models.TicketTypeRequest,
		DispatchKind:     childKind,
		IncidentID:       &incident.ID,
		Title:            in.Title,
		Description:      in.Description,
		Priority:         in.Priority,
		Address:          in.Address,
		Latitude:         in.Latitude,
		Longitude:        in.Longitude,
		AssetID:          in.AssetID,
		ExternalSystemID: in.ExternalSystemID,
		ExternalID:       in.ExternalID,
	})

	if err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): create request: %w", err)
	}

	if err = t.recordCreatedTicket(ctx, tx, request, "Request created and attached to incident", false, in.ActorUserID); err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): record request: %w", err)
	}

	result := &models.CreateRequestResult{
		Request:          request,
		Incident:         incident,
		DuplicateMatched: duplicateMatched,
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: CreateRequest(): commit: %w", err)
	}

	return result, nil
}

// AttachRequest связывает обращение с инцидентом и записывает событие в outbox.
// Смена связи также пересчитывает завершение прежнего и нового инцидентов.
func (t *TicketRepoStruct) AttachRequest(ctx context.Context, in *models.AttachRequestInput) (*models.Ticket, error) {
	return t.changeRequestIncident(ctx, in.RequestID, &in.IncidentID, in.ChangedBy, in.Reason, "ticket.request_attached")
}

// DetachRequest снимает связь обращения с инцидентом и записывает событие в outbox.
// После отвязки пересчитывается возможность завершения прежнего инцидента.
func (t *TicketRepoStruct) DetachRequest(ctx context.Context, in *models.DetachRequestInput) (*models.Ticket, error) {
	return t.changeRequestIncident(ctx, in.RequestID, nil, in.ChangedBy, in.Reason, "ticket.request_detached")
}

// ListIncidentRequests возвращает страницу неархивных обращений инцидента от новых
// к старым. Общее количество вычисляется оконной функцией и равно нулю на пустой странице.
func (t *TicketRepoStruct) ListIncidentRequests(
	ctx context.Context,
	in *models.ListIncidentRequestsInput,
) ([]*models.Ticket, int64, error) {
	const query = `
		SELECT
			` + ticketWithRelationColumns + `,
			COUNT(*) OVER()
		FROM tickets
		WHERE incident_id = $1
		  AND ticket_type = 'REQUEST'
		  AND status <> 'ARCHIVED'
		ORDER BY created_at DESC, id DESC
		LIMIT $2 OFFSET $3
	`

	rows, err := t.readPool.Query(ctx, query, in.IncidentID, in.Limit, in.Offset)

	if err != nil {
		return nil, 0, fmt.Errorf("repository: ListIncidentRequests(): query: %w", err)
	}

	defer rows.Close()

	requests := make([]*models.Ticket, 0, in.Limit)
	var total int64

	for rows.Next() {
		request, count, scanErr := scanTicketWithRelationAndCount(rows)

		if scanErr != nil {
			return nil, 0, fmt.Errorf("repository: ListIncidentRequests(): scan: %w", scanErr)
		}

		total = count
		requests = append(requests, request)
	}

	if err = rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("repository: ListIncidentRequests(): rows: %w", err)
	}

	return requests, total, nil
}

// IncidentHasDepartment сообщает, есть ли у инцидента неархивное обращение ведомства.
// Для nil departmentID возвращает false без запроса к базе.
func (t *TicketRepoStruct) IncidentHasDepartment(
	ctx context.Context,
	incidentID uuid.UUID,
	departmentID *uuid.UUID,
) (bool, error) {
	if departmentID == nil {
		return false, nil
	}

	const query = `
		SELECT EXISTS (
			SELECT 1
			FROM tickets
			WHERE incident_id = $1
			  AND department_id = $2
			  AND ticket_type = 'REQUEST'
			  AND status <> 'ARCHIVED'
		)
	`

	var exists bool

	if err := t.readPool.QueryRow(ctx, query, incidentID, *departmentID).Scan(&exists); err != nil {
		return false, fmt.Errorf("repository: IncidentHasDepartment(): query: %w", err)
	}

	return exists, nil
}

// lockDuplicateScope сериализует поиск дубликатов для пары ведомство–категория
// с помощью advisory-блокировки, удерживаемой до конца транзакции exec.
func (t *TicketRepoStruct) lockDuplicateScope(
	ctx context.Context,
	exec Querier,
	departmentID uuid.UUID,
	categoryID uuid.UUID,
) error {
	key := departmentID.String() + ":" + categoryID.String()
	_, err := exec.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key)

	return err
}

// findDuplicateIncident ищет ближайший активный инцидент того же ведомства и категории
// в пределах DuplicateWindow и DuplicateRadiusMeters и блокирует найденную строку.
// При равном расстоянии выбирает более новый; отсутствие совпадения возвращает nil, nil.
func (t *TicketRepoStruct) findDuplicateIncident(
	ctx context.Context,
	exec Querier,
	in *models.CreateRequestInput,
) (*models.Ticket, error) {
	const query = `
		SELECT
			` + ticketWithRelationColumns + `
		FROM tickets
		WHERE department_id = $1
		  AND category_id = $2
		  AND ticket_type = 'INCIDENT'
		  AND status IN ('NEW', 'ASSIGNED', 'IN_PROGRESS')
		  AND created_at >= $3
		  AND ($7::uuid IS NULL OR asset_id = $7)
		  AND 2 * 6371000 * asin(
			LEAST(1, sqrt(
				power(sin(radians(latitude - $4) / 2), 2)
				+ cos(radians($4)) * cos(radians(latitude))
				* power(sin(radians(longitude - $5) / 2), 2)
			))
		  ) <= $6
		ORDER BY
		  2 * 6371000 * asin(
			LEAST(1, sqrt(
				power(sin(radians(latitude - $4) / 2), 2)
				+ cos(radians($4)) * cos(radians(latitude))
				* power(sin(radians(longitude - $5) / 2), 2)
			))
		  ),
		  created_at DESC
	LIMIT 1
	FOR UPDATE
	`

	row := exec.QueryRow(
		ctx,
		query,
		in.DepartmentID,
		in.CategoryID,
		time.Now().UTC().Add(-models.DuplicateWindow),
		in.Latitude,
		in.Longitude,
		models.DuplicateRadiusMeters,
		in.AssetID,
	)

	incident, err := scanTicketWithRelation(row)

	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}

	return incident, err
}

// findExternalRequest ищет и блокирует обращение по ведомству, внешней системе и ID.
// Возвращает существующую пару с DuplicateMatched=true; отсутствие даёт found=false,
// а обращение без связи с инцидентом — ErrInvalidTicketRelation.
func (t *TicketRepoStruct) findExternalRequest(
	ctx context.Context,
	exec Querier,
	departmentID uuid.UUID,
	externalSystemID uuid.UUID,
	externalID string,
) (*models.CreateRequestResult, bool, error) {
	const query = `
		SELECT
			` + ticketWithRelationColumns + `
		FROM tickets
		WHERE department_id = $1
		  AND external_system_id = $2
		  AND external_id = $3
		  AND ticket_type = 'REQUEST'
		FOR UPDATE
	`

	request, err := scanTicketWithRelation(exec.QueryRow(ctx, query, departmentID, externalSystemID, externalID))

	if errors.Is(err, ErrNotFound) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, err
	}

	if request.IncidentID == nil {
		return nil, false, models.ErrInvalidTicketRelation
	}

	incident, err := t.getTicketWithRelation(ctx, exec, *request.IncidentID, false)

	if err != nil {
		return nil, false, err
	}

	return &models.CreateRequestResult{
		Request:          request,
		Incident:         incident,
		DuplicateMatched: true,
	}, true, nil
}

type requestTicketInsert struct {
	ID           uuid.UUID
	DepartmentID uuid.UUID
	CategoryID   uuid.UUID
	UserID       uuid.UUID
	Type         models.TicketType
	DispatchKind models.DispatchKind
	IncidentID   *uuid.UUID

	Title       string
	Description string
	Priority    models.TicketPriority
	Address     string
	Latitude    float64
	Longitude   float64
	AssetID     *uuid.UUID

	ExternalSystemID *uuid.UUID
	ExternalID       *string
}

// insertRequestTicket вставляет обращение или инцидент в статусе NEW через exec
// и возвращает запись со связями. Историю и событие создания не записывает.
func (t *TicketRepoStruct) insertRequestTicket(
	ctx context.Context,
	exec Querier,
	in requestTicketInsert,
) (*models.Ticket, error) {
	const query = `
		INSERT INTO tickets (
			id, department_id, category_id, user_id, brigade_id,
			title, description, status, priority,
			address, latitude, longitude,
			created_at, updated_at, assigned_at, completed_at, canceled_at,
			asset_id, ticket_type, incident_id, external_system_id, external_id, dispatch_kind
		)
		VALUES (
			$1, $2, $3, $4, NULL,
			$5, $6, 'NEW', $7,
			$8, $9, $10,
			now(), now(), NULL, NULL, NULL,
			$11, $12, $13, $14, $15, $16
		)
		RETURNING
			` + ticketWithRelationColumns + `
	`

	row := exec.QueryRow(
		ctx,
		query,
		in.ID,
		in.DepartmentID,
		in.CategoryID,
		in.UserID,
		in.Title,
		in.Description,
		in.Priority,
		in.Address,
		in.Latitude,
		in.Longitude,
		in.AssetID,
		in.Type,
		in.IncidentID,
		in.ExternalSystemID,
		in.ExternalID,
		in.DispatchKind,
	)

	return scanTicketWithRelation(row)
}

// recordCreatedTicket добавляет начальный статус NEW от имени реального исполнителя
// и событие создания в outbox через тот же exec.
func (t *TicketRepoStruct) recordCreatedTicket(
	ctx context.Context,
	exec Querier,
	ticket *models.Ticket,
	comment string,
	fromRequest bool,
	actor *uuid.UUID,
) error {
	if err := t.insertTicketStatusHistory(
		ctx,
		exec,
		ticket.ID,
		ticket.DepartmentID,
		nil,
		models.TicketStatusNew,
		actor,
		&comment,
	); err != nil {
		return err
	}

	return t.insertTicketCreatedOutboxEvent(ctx, exec, ticket, fromRequest, actor)
}

// changeRequestIncident транзакционно меняет связь обращения, записывает событие
// и пересчитывает завершение затронутых инцидентов. nil incidentID снимает связь;
// неверный тип, терминальный целевой инцидент и повторная привязка возвращают ошибку.
func (t *TicketRepoStruct) changeRequestIncident(
	ctx context.Context,
	requestID uuid.UUID,
	incidentID *uuid.UUID,
	changedBy uuid.UUID,
	reason string,
	eventType string,
) (*models.Ticket, error) {
	tx, err := beginCommandTx(ctx, t.writePool)

	if err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): begin tx: %w", err)
	}

	defer rollbackTxOnCancel(ctx, tx)()

	if err = lockRequestRelation(ctx, tx, requestID); err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): lock request relation: %w", err)
	}

	request, err := t.getTicketWithRelation(ctx, tx, requestID, false)

	if err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): get request: %w", err)
	}

	incidentIDs := make([]uuid.UUID, 0, 2)

	if request.IncidentID != nil {
		incidentIDs = append(incidentIDs, *request.IncidentID)
	}

	if incidentID != nil {
		incidentIDs = append(incidentIDs, *incidentID)
	}

	if err = lockIncidentAggregations(ctx, tx, incidentIDs...); err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): lock incidents: %w", err)
	}

	request, err = t.getTicketWithRelationByDepartment(
		ctx,
		tx,
		request.DepartmentID,
		requestID,
		true,
	)

	if err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): lock request: %w", err)
	}

	if request.Type != models.TicketTypeRequest {
		return nil, models.ErrInvalidTicketType
	}
	if request.DispatchKind == models.DispatchReport && incidentID == nil {
		return nil, models.ErrInvalidTicketRelation
	}

	if request.Status != models.TicketStatusNew && request.Status != models.TicketStatusAssigned && request.Status != models.TicketStatusInProgress {
		return nil, models.ErrTicketTerminalState
	}

	if incidentID != nil {
		incident, getErr := t.getTicketWithRelation(ctx, tx, *incidentID, false)

		if getErr != nil {
			return nil, fmt.Errorf("repository: changeRequestIncident(): find incident: %w", getErr)
		}

		incident, getErr = t.getTicketWithRelationByDepartment(
			ctx,
			tx,
			incident.DepartmentID,
			*incidentID,
			true,
		)

		if getErr != nil {
			return nil, fmt.Errorf("repository: changeRequestIncident(): get incident: %w", getErr)
		}

		if incident.Type != models.TicketTypeIncident || (incident.DispatchKind == models.DispatchIncidentWork && request.DispatchKind != models.DispatchReport) {
			return nil, models.ErrInvalidTicketRelation
		}

		if incident.Status == models.TicketStatusDone || incident.Status == models.TicketStatusCanceled {
			return nil, models.ErrTicketTerminalState
		}

		if request.IncidentID != nil && *request.IncidentID == *incidentID {
			return nil, models.ErrRequestAlreadyAttached
		}

	}

	const query = `
		UPDATE tickets
		SET incident_id = $1,
			updated_at = now()
		WHERE department_id = $2
		  AND id = $3
		  AND ticket_type = 'REQUEST'
		RETURNING
			` + ticketWithRelationColumns + `
	`

	updated, err := scanTicketWithRelation(tx.QueryRow(ctx, query, incidentID, request.DepartmentID, request.ID))

	if err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): update request: %w", err)
	}

	payload := map[string]any{
		"ticket_id":     updated.ID,
		"department_id": updated.DepartmentID,
		"dispatch_kind": updated.DispatchKind,
		"ticket_type":   updated.Type,
		"incident_id":   updated.IncidentID,
		"asset_id":      updated.AssetID,
		"category_id":   updated.CategoryID,
		"title":         updated.Title,
		"priority":      updated.Priority,
		"updated_at":    updated.UpdatedAt,
		"changed_by":    changedBy,
		"actor_id":      changedBy,
		"aggregate_id":  updated.ID,
		"occurred_at":   updated.UpdatedAt,
		"reason":        reason,
	}

	if err = t.insertOutboxEvent(ctx, tx, "ticket", updated.ID, eventType, payload); err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): insert event: %w", err)
	}

	if request.IncidentID != nil {

		if err = t.reconcileIncidentCompletion(ctx, tx, *request.IncidentID, changedBy); err != nil {
			return nil, fmt.Errorf("repository: changeRequestIncident(): reconcile previous incident: %w", err)
		}

	}

	if incidentID != nil && (request.IncidentID == nil || *request.IncidentID != *incidentID) {

		if err = t.reconcileIncidentCompletion(ctx, tx, *incidentID, changedBy); err != nil {
			return nil, fmt.Errorf("repository: changeRequestIncident(): reconcile incident: %w", err)
		}

	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: changeRequestIncident(): commit: %w", err)
	}

	return updated, nil
}

// lockWorkflowIncident блокирует агрегат до строки заявки. Тот же порядок
// использует перенос обращения: команды не ждут друг друга в обратном порядке.
func (t *TicketRepoStruct) lockWorkflowIncident(ctx context.Context, q Querier, id uuid.UUID) error {
	ticket, err := t.getTicketWithRelation(ctx, q, id, false)
	if err != nil {
		return err
	}
	if ticket.Type == models.TicketTypeIncident {
		return lockIncidentAggregations(ctx, q, id)
	}
	if ticket.IncidentID != nil {
		return lockIncidentAggregations(ctx, q, *ticket.IncidentID)
	}
	return nil
}

// lockRequestRelation блокирует изменение связи обращения до конца транзакции exec.
func lockRequestRelation(ctx context.Context, exec Querier, requestID uuid.UUID) error {
	key := "request-relation:" + requestID.String()
	_, err := exec.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key)

	return err
}

// lockIncidentAggregations берёт транзакционные advisory-блокировки инцидентов
// в порядке UUID для согласованного пересчёта; повторы и нулевые UUID пропускает.
func lockIncidentAggregations(ctx context.Context, exec Querier, incidentIDs ...uuid.UUID) error {
	uniqueIDs := make(map[string]struct{}, len(incidentIDs))
	keys := make([]string, 0, len(incidentIDs))

	for _, incidentID := range incidentIDs {

		if incidentID == uuid.Nil {
			continue
		}

		key := incidentID.String()

		if _, exists := uniqueIDs[key]; exists {
			continue
		}

		uniqueIDs[key] = struct{}{}
		keys = append(keys, key)
	}

	sort.Strings(keys)

	for _, key := range keys {

		if _, err := exec.Exec(
			ctx,
			`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			"incident-aggregation:"+key,
		); err != nil {
			return err
		}

	}

	return nil
}

// reconcileIncidentCompletion переводит нетерминальный инцидент в DONE, если у него
// есть неархивные обращения и все они DONE, добавляя историю и событие завершения.
// Выполняется через exec; уже завершённые и отменённые инциденты не изменяет.
func (t *TicketRepoStruct) reconcileIncidentCompletion(
	ctx context.Context,
	exec Querier,
	incidentID uuid.UUID,
	changedBy uuid.UUID,
) error {
	incident, err := t.getTicketWithRelation(ctx, exec, incidentID, false)

	if err != nil {
		return err
	}

	if incident.Type != models.TicketTypeIncident {
		return models.ErrInvalidTicketRelation
	}

	if incident.Status == models.TicketStatusDone || incident.Status == models.TicketStatusCanceled {
		return nil
	}

	incident, err = t.getTicketWithRelationByDepartment(
		ctx,
		exec,
		incident.DepartmentID,
		incident.ID,
		true,
	)

	if err != nil {
		return err
	}

	total, incomplete, err := t.incidentPartCounts(ctx, exec, incidentID)

	if err != nil {
		return err
	}

	if total == 0 || incomplete > 0 {
		return nil
	}

	const query = `
		UPDATE tickets
		SET status = 'DONE',
			completed_at = now(),
			updated_at = now()
		WHERE department_id = $1
		  AND id = $2
		  AND ticket_type = 'INCIDENT'
		  AND status NOT IN ('DONE', 'CANCELED')
		RETURNING
			` + ticketWithRelationColumns + `
	`

	completed, err := scanTicketWithRelation(exec.QueryRow(
		ctx,
		query,
		incident.DepartmentID,
		incident.ID,
	))

	if err != nil {
		return err
	}

	comment := "All incident requests completed"

	if err = t.insertTicketStatusHistory(
		ctx,
		exec,
		completed.ID,
		completed.DepartmentID,
		&incident.Status,
		models.TicketStatusDone,
		&changedBy,
		&comment,
	); err != nil {
		return err
	}

	if err = t.settleIncidentReports(ctx, exec, completed, changedBy); err != nil {
		return err
	}

	return t.publishTicketTransition(ctx, exec, completed, "ticket.completed", &changedBy)
}

// settleIncidentReports завершает неотозванные сообщения вместе с инцидентом.
// Группировка по ведомству сохраняет ключ распределения Citus в каждой записи.
func (t *TicketRepoStruct) settleIncidentReports(ctx context.Context, q Querier, incident *models.Ticket, actor uuid.UUID) error {
	if incident.Type != models.TicketTypeIncident || (incident.Status != models.TicketStatusDone && incident.Status != models.TicketStatusCanceled) {
		return nil
	}

	const departmentsSQL = `
		SELECT DISTINCT department_id
		FROM tickets
		WHERE incident_id = $1 AND dispatch_kind = 'REPORT' AND status = 'NEW'
		ORDER BY department_id`

	rows, err := q.Query(ctx, departmentsSQL, incident.ID)
	if err != nil {
		return err
	}

	departments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])

	if err != nil || len(departments) == 0 {
		return err
	}

	// Фиксируем исходное бизнес-время транзакции на координаторе Citus.
	var settledAt time.Time

	if err := q.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&settledAt); err != nil {
		return fmt.Errorf("read incident settlement time: %w", err)
	}

	for _, department := range departments {
		if err := t.settleDepartmentReports(ctx, q, incident, department, actor, settledAt); err != nil {
			return err
		}
	}

	return nil
}

// settleDepartmentReports меняет только открытые сообщения одного ведомства.
// Время результата вычислено один раз на всю транзакцию; nullable параметры
// позволяют Citus выполнить UPDATE без вызова функции в ветках CASE.
// RETURNING ограничивает историю и уведомления фактически изменёнными строками.
func (t *TicketRepoStruct) settleDepartmentReports(
	ctx context.Context,
	q Querier,
	incident *models.Ticket,
	department, actor uuid.UUID,
	settledAt time.Time,
) error {
	var completedAt, canceledAt *time.Time

	switch incident.Status {
	case models.TicketStatusDone:
		completedAt = &settledAt
	case models.TicketStatusCanceled:
		canceledAt = &settledAt
	}

	const updateReports = `
		UPDATE tickets
		SET status = $3::varchar,
		    completed_at = $4::timestamptz,
		    canceled_at = $5::timestamptz,
		    updated_at = $6::timestamptz
		WHERE department_id = $1 AND incident_id = $2 AND dispatch_kind = 'REPORT' AND status = 'NEW'
		RETURNING id, user_id`

	rows, err := q.Query(ctx, updateReports, department, incident.ID, string(incident.Status), completedAt, canceledAt, settledAt)

	if err != nil {
		return err
	}

	type recipient struct {
		ID    uuid.UUID
		Owner uuid.UUID
	}

	reports, err := pgx.CollectRows(rows, pgx.RowToStructByPos[recipient])

	if err != nil || len(reports) == 0 {
		return err
	}

	ids := make([]uuid.UUID, len(reports))
	owners := make([]uuid.UUID, len(reports))

	for i, report := range reports {
		ids[i] = report.ID
		owners[i] = report.Owner
	}

	const insertHistory = `
		INSERT INTO ticket_status_history(id, department_id, ticket_id, old_status, new_status, changed_by, comment, created_at)
		SELECT gen_random_uuid(), $1::uuid, id, 'NEW', $3::varchar, $4::uuid, 'Outcome of linked incident', $5::timestamptz
		FROM unnest($2::uuid[]) AS u(id)`

	if _, err := q.Exec(ctx, insertHistory, department, ids, string(incident.Status), actor, settledAt); err != nil {
		return err
	}

	// Результат доставляется владельцу сообщения; не считается отдельным ремонтом.
	const publish = `
		INSERT INTO outbox_events(id, aggregate_type, aggregate_id, event_type, payload, status, attempts, created_at)
		SELECT gen_random_uuid(), 'ticket', id, 'ticket.report_settled',
		       jsonb_build_object(
		           'ticket_id', id, 'user_id', owner, 'department_id', $3::uuid,
		           'incident_id', $4::uuid, 'category_id', $5::uuid, 'status', $6::text,
		           'ticket_type', 'REQUEST', 'dispatch_kind', 'REPORT',
		           'actor_id', $7::uuid, 'aggregate_id', id, 'occurred_at', $8::timestamptz
		       ), 'PENDING', 0, $8::timestamptz
		FROM unnest($1::uuid[], $2::uuid[]) AS u(id, owner)`

	_, err = q.Exec(ctx, publish, ids, owners, department, incident.ID, incident.CategoryID, string(incident.Status), actor, settledAt)

	return err
}

// incidentPartCounts считает только обязательные работы. Отзыв сообщения не мешает
// закрытию инцидента, а отменённая работа требует решения диспетчера.
func (t *TicketRepoStruct) incidentPartCounts(
	ctx context.Context,
	exec Querier,
	incidentID uuid.UUID,
) (int64, int64, error) {
	const query = `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE status <> 'DONE')
		FROM tickets
		WHERE incident_id = $1
		  AND ticket_type = 'REQUEST'
		  AND dispatch_kind <> 'REPORT'
		  AND status <> 'ARCHIVED'
	`

	var total int64
	var incomplete int64

	if err := exec.QueryRow(ctx, query, incidentID).Scan(&total, &incomplete); err != nil {
		return 0, 0, err
	}

	return total, incomplete, nil
}

// ensureIncidentMayCancel не бросает активные работы при отмене родителя.
// Отменённая часть SUMMARY не считается успешной, но не запрещает диспетчеру
// явно отменить весь инцидент после остановки остальных работ.
func (t *TicketRepoStruct) ensureIncidentMayCancel(ctx context.Context, q Querier, incident *models.Ticket) error {
	if incident.DispatchKind != models.DispatchSummary {
		return t.ensureIncidentPartsComplete(ctx, q, incident.ID)
	}

	const query = `
		SELECT EXISTS (
		    SELECT 1 FROM tickets
		    WHERE incident_id = $1 AND ticket_type = 'REQUEST' AND dispatch_kind <> 'REPORT'
		      AND status NOT IN ('DONE', 'CANCELED', 'ARCHIVED')
		)`

	var hasActiveWork bool
	if err := q.QueryRow(ctx, query, incident.ID).Scan(&hasActiveWork); err != nil {
		return err
	}

	if hasActiveWork {
		return models.ErrIncidentPartsIncomplete
	}

	return nil
}

// ensureIncidentPartsComplete возвращает ErrIncidentPartsIncomplete, если у инцидента
// есть неархивные обращения не в статусе DONE. Отсутствие обращений допустимо.
func (t *TicketRepoStruct) ensureIncidentPartsComplete(
	ctx context.Context,
	exec Querier,
	incidentID uuid.UUID,
) error {
	total, incomplete, err := t.incidentPartCounts(ctx, exec, incidentID)

	if err != nil {
		return err
	}

	if total > 0 && incomplete > 0 {
		return models.ErrIncidentPartsIncomplete
	}

	return nil
}

// getTicketWithRelation читает неархивную заявку со связями по ID через exec.
// При forUpdate блокирует строку; отсутствие заявки возвращает ErrNotFound.
func (t *TicketRepoStruct) getTicketWithRelation(
	ctx context.Context,
	exec Querier,
	ticketID uuid.UUID,
	forUpdate bool,
) (*models.Ticket, error) {
	query := `
		SELECT
			` + ticketWithRelationColumns + `
		FROM tickets
		WHERE id = $1
		  AND status <> 'ARCHIVED'
	`

	if forUpdate {
		query += " FOR UPDATE"
	}

	return scanTicketWithRelation(exec.QueryRow(ctx, query, ticketID))
}

// getTicketWithRelationByDepartment читает неархивную заявку со связями по ведомству
// и ID. При forUpdate блокирует строку; отсутствие возвращает ErrNotFound.
func (t *TicketRepoStruct) getTicketWithRelationByDepartment(
	ctx context.Context,
	exec Querier,
	departmentID uuid.UUID,
	ticketID uuid.UUID,
	forUpdate bool,
) (*models.Ticket, error) {
	query := `
		SELECT
			` + ticketWithRelationColumns + `
		FROM tickets
		WHERE department_id = $1
		  AND id = $2
		  AND status <> 'ARCHIVED'
	`

	if forUpdate {
		query += " FOR UPDATE"
	}

	return scanTicketWithRelation(exec.QueryRow(ctx, query, departmentID, ticketID))
}

// scanTicketWithRelation читает поля ticketWithRelationColumns и восстанавливает
// необязательные значения заявки. pgx.ErrNoRows преобразуется в ErrNotFound.
func scanTicketWithRelation(s scanner) (*models.Ticket, error) {
	ticket, _, err := scanTicketWithRelationValues(s, false)

	return ticket, err
}

// scanTicketWithRelationAndCount читает заявку со связями и следующий за ней счётчик
// общего количества. pgx.ErrNoRows преобразуется в ErrNotFound.
func scanTicketWithRelationAndCount(s scanner) (*models.Ticket, int64, error) {
	return scanTicketWithRelationValues(s, true)
}

// scanTicketWithRelationValues читает заявку со связями и, при withCount, общий счётчик.
// Преобразует pgx.ErrNoRows в ErrNotFound и возвращает ошибки разбора необязательных UUID.
func scanTicketWithRelationValues(s scanner, withCount bool) (*models.Ticket, int64, error) {
	var ticket models.Ticket

	var brigadeID sql.NullString
	var assignedAt sql.NullTime
	var completedAt sql.NullTime
	var canceledAt sql.NullTime
	var assetID sql.NullString
	var incidentID sql.NullString
	var externalSystemID sql.NullString
	var externalID sql.NullString
	var total int64

	destinations := []any{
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
		&ticket.Type,
		&incidentID,
		&externalSystemID,
		&externalID,
		&ticket.DispatchKind,
	}

	if withCount {
		destinations = append(destinations, &total)
	}

	if err := s.Scan(destinations...); err != nil {

		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrNotFound
		}

		return nil, 0, err
	}

	if err := applyOptionalTicketValues(
		&ticket,
		brigadeID,
		assetID,
		incidentID,
		externalSystemID,
		externalID,
		assignedAt,
		completedAt,
		canceledAt,
	); err != nil {
		return nil, 0, err
	}

	return &ticket, total, nil
}

// applyOptionalTicketValues заполняет ticket значениями ненулевых SQL-полей.
// NULL оставляет текущее поле без изменений; некорректный UUID прерывает заполнение
// с ошибкой, сохраняя уже внесённые изменения.
func applyOptionalTicketValues(
	ticket *models.Ticket,
	brigadeID sql.NullString,
	assetID sql.NullString,
	incidentID sql.NullString,
	externalSystemID sql.NullString,
	externalID sql.NullString,
	assignedAt sql.NullTime,
	completedAt sql.NullTime,
	canceledAt sql.NullTime,
) error {
	optionalUUIDs := []struct {
		value  sql.NullString
		target **uuid.UUID
	}{
		{value: brigadeID, target: &ticket.BrigadeID},
		{value: assetID, target: &ticket.AssetID},
		{value: incidentID, target: &ticket.IncidentID},
		{value: externalSystemID, target: &ticket.ExternalSystemID},
	}

	for _, optional := range optionalUUIDs {

		if !optional.value.Valid {
			continue
		}

		parsed, err := uuid.Parse(optional.value.String)

		if err != nil {
			return err
		}

		*optional.target = &parsed
	}

	if externalID.Valid {
		ticket.ExternalID = &externalID.String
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

	return nil
}
