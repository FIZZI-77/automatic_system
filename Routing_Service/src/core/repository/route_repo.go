package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"routing/models"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/trace"
)

type RouteRepo struct {
	writePool *pgxpool.Pool
	readPool  *pgxpool.Pool
}

// NewRouteRepo создаёт хранилище маршрутов; при nil readPool читает через writePool.
func NewRouteRepo(
	writePool *pgxpool.Pool,
	readPool *pgxpool.Pool,
) *RouteRepo {

	if readPool == nil {
		readPool = writePool
	}

	return &RouteRepo{
		writePool: writePool,
		readPool:  readPool,
	}
}

// CreateRoute сохраняет маршрут и событие создания в одной транзакции.
// При конфликте единственного открытого маршрута заявки возвращает существующий
// для той же бригады либо ErrConflict для другой; route не изменяет.
func (r *RouteRepo) CreateRoute(
	ctx context.Context,
	route *models.Route,
) (*models.Route, error) {
	tx, err := r.writePool.Begin(ctx)

	if err != nil {
		return nil, fmt.Errorf("repository: begin create route: %w", err)
	}

	defer tx.Rollback(ctx)

	if err := LockTicketLifecycle(ctx, tx, route.TicketID); err != nil {
		return nil, err
	}

	closed, err := hasFinalEvent(ctx, tx, route.TicketID)
	if err != nil {
		return nil, err
	}
	if closed {
		return nil, fmt.Errorf("%w: ticket already closed", models.ErrConflict)
	}

	if err = writeRoute(ctx, tx, route); err != nil {
		var databaseError *pgconn.PgError

		if errors.As(err, &databaseError) && (databaseError.ConstraintName == "routes_one_open_route_per_ticket_idx" || databaseError.ConstraintName == "routes_pkey") {
			_ = tx.Rollback(ctx)
			existing, lookupErr := r.GetOpenRouteByTicket(ctx, route.TicketID)

			if lookupErr != nil {
				return nil, lookupErr
			}

			if existing.BrigadeID != route.BrigadeID || existing.Destination != route.Destination {
				return nil, models.ErrConflict
			}

			return existing, nil
		}

		return nil, err
	}

	if err = appendEvent(ctx, tx, "routing.route.created.v1", route); err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: commit create route: %w", err)
	}

	return route, nil
}

// GetRoute читает актуальный маршрут по ID из primary и декодирует JSON-поля.
// Отсутствие записи возвращает как ErrNotFound.
func (r *RouteRepo) GetRoute(
	ctx context.Context,
	id string,
) (*models.Route, error) {
	const query = `SELECT
  id,
  ticket_id,
  brigade_id,
  status,
  origin,
  destination,
  waypoints,
  options,
  calculation,
  revision,
  created_at,
  updated_at
 FROM routes
 WHERE id = $1`

	route, err := scanRoute(r.writePool.QueryRow(ctx, query, id))

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, models.ErrNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("repository: get route: %w", err)
	}

	return route, nil
}

// GetOpenRouteByTicket возвращает новейший маршрут заявки в PLANNED или ACTIVE
// из primary. Отсутствие открытого маршрута даёт ErrNotFound.
func (r *RouteRepo) GetOpenRouteByTicket(ctx context.Context, ticketID string) (*models.Route, error) {
	const query = `SELECT
  id, ticket_id, brigade_id, status, origin, destination, waypoints,
  options, calculation, revision, created_at, updated_at
 FROM routes
 WHERE ticket_id = $1 AND status IN ('PLANNED', 'ACTIVE')
 ORDER BY created_at DESC
 LIMIT 1`

	route, err := scanRoute(r.writePool.QueryRow(ctx, query, ticketID))

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, models.ErrNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("repository: get open route by ticket: %w", err)
	}

	return route, nil
}

// UpdateCalculation транзакционно заменяет начало, расчёт, ревизию и время обновления
// маршрута и цель из актуального Ticket. Проверяет предыдущую ревизию и открытый статус.
func (r *RouteRepo) UpdateCalculation(
	ctx context.Context,
	route *models.Route,
) (*models.Route, error) {
	origin, err := json.Marshal(route.Origin)

	if err != nil {
		return nil, fmt.Errorf("repository: encode origin: %w", err)
	}

	calculation, err := json.Marshal(route.Calculation)

	if err != nil {
		return nil, fmt.Errorf("repository: encode calculation: %w", err)
	}

	tx, err := r.writePool.Begin(ctx)

	if err != nil {
		return nil, fmt.Errorf("repository: begin recalculate route: %w", err)
	}

	defer tx.Rollback(ctx)

	destination, err := json.Marshal(route.Destination)
	if err != nil {
		return nil, fmt.Errorf("repository: encode destination: %w", err)
	}

	const query = `UPDATE routes
 SET
  destination = $6,
  origin = $2,
  calculation = $3,
  revision = $4,
  updated_at = $5
 WHERE id = $1 AND revision = $4::integer - 1 AND status IN ('PLANNED', 'ACTIVE')
 RETURNING
  id,
  ticket_id,
  brigade_id,
  status,
  origin,
  destination,
  waypoints,
  options,
  calculation,
  revision,
  created_at,
  updated_at`

	updated, err := scanRoute(
		tx.QueryRow(
			ctx,
			query,
			route.ID,
			origin,
			calculation,
			route.Revision,
			route.UpdatedAt,
			destination,
		),
	)

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: route closed or concurrently recalculated", models.ErrConflict)
	}

	if err != nil {
		return nil, fmt.Errorf("repository: recalculate route: %w", err)
	}

	if err = appendEvent(ctx, tx, "routing.route.recalculated.v1", updated); err != nil {
		return nil, err
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("repository: commit recalculate route: %w", err)
	}

	return updated, nil
}

// ListRoutes возвращает страницу маршрутов по заявке, бригаде и статусу от новых
// к старым с отдельным общим счётчиком. Требует ненулевой in с подготовленной пагинацией.
func (r *RouteRepo) ListRoutes(
	ctx context.Context,
	in *models.ListRoutesInput,
) (*models.ListRoutesResult, error) {
	where := []string{"TRUE"}
	args := make([]any, 0, 5)

	add := func(expression string, value any) {
		args = append(args, value)
		where = append(
			where,
			fmt.Sprintf(expression, len(args)),
		)
	}

	if in.TicketID != nil {
		add("ticket_id = $%d", *in.TicketID)
	}
	if in.AllowedTicketIDs != nil {
		add("ticket_id = ANY($%d::uuid[])", in.AllowedTicketIDs)
	}

	if in.BrigadeID != nil {
		add("brigade_id = $%d", *in.BrigadeID)
	}

	if in.Status != nil {
		add("status = $%d", *in.Status)
	}

	clause := strings.Join(where, " AND ")
	var total int64

	if err := r.readPool.QueryRow(
		ctx,
		"SELECT count(*) FROM routes WHERE "+clause,
		args...,
	).Scan(&total); err != nil {
		return nil, fmt.Errorf("repository: count routes: %w", err)
	}

	args = append(args, in.Limit, in.Offset)
	query := `SELECT
  id,
  ticket_id,
  brigade_id,
  status,
  origin,
  destination,
  waypoints,
  options,
  calculation,
  revision,
  created_at,
  updated_at
 FROM routes
 WHERE ` + clause + fmt.Sprintf(
		" ORDER BY created_at DESC LIMIT $%d OFFSET $%d",
		len(args)-1,
		len(args),
	)

	rows, err := r.readPool.Query(ctx, query, args...)

	if err != nil {
		return nil, fmt.Errorf("repository: list routes: %w", err)
	}

	defer rows.Close()

	result := &models.ListRoutesResult{
		Routes: make([]*models.Route, 0, in.Limit),
		Total:  total,
	}
	for rows.Next() {
		route, scanErr := scanRoute(rows)

		if scanErr != nil {
			return nil, fmt.Errorf("repository: scan route: %w", scanErr)
		}

		result.Routes = append(result.Routes, route)
	}

	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: route rows: %w", err)
	}

	return result, nil
}

// writeRoute сериализует точки, опции и расчёт в JSON и вставляет маршрут через tx.
// Историю событий не записывает; возвращает ошибки сериализации или вставки.
func writeRoute(
	ctx context.Context,
	tx pgx.Tx,
	route *models.Route,
) error {
	origin, err := json.Marshal(route.Origin)

	if err != nil {
		return fmt.Errorf("repository: encode origin: %w", err)
	}

	destination, err := json.Marshal(route.Destination)

	if err != nil {
		return fmt.Errorf("repository: encode destination: %w", err)
	}

	waypoints, err := json.Marshal(route.Waypoints)

	if err != nil {
		return fmt.Errorf("repository: encode waypoints: %w", err)
	}

	options, err := json.Marshal(route.Options)

	if err != nil {
		return fmt.Errorf("repository: encode options: %w", err)
	}

	calculation, err := json.Marshal(route.Calculation)

	if err != nil {
		return fmt.Errorf("repository: encode calculation: %w", err)
	}

	const query = `INSERT INTO routes(
  id,
  ticket_id,
  brigade_id,
  status,
  origin,
  destination,
  waypoints,
  options,
  calculation,
  revision,
  created_at,
  updated_at
 ) VALUES(
  $1, $2, $3, $4, $5, $6,
  $7, $8, $9, $10, $11, $12
 )`

	if _, err = tx.Exec(
		ctx,
		query,
		route.ID,
		route.TicketID,
		route.BrigadeID,
		route.Status,
		origin,
		destination,
		waypoints,
		options,
		calculation,
		route.Revision,
		route.CreatedAt,
		route.UpdatedAt,
	); err != nil {
		return fmt.Errorf("repository: create route: %w", err)
	}

	return nil
}

// appendEvent сохраняет через tx событие со снимком маршрута, показателями расчёта,
// версией схемы и trace ID. Время события берёт из route.UpdatedAt.
func appendEvent(
	ctx context.Context,
	tx pgx.Tx,
	eventType string,
	route *models.Route,
) error {
	eventID := uuid.New()
	payload, err := json.Marshal(struct {
		*models.Route
		EventID         uuid.UUID `json:"event_id"`
		EventType       string    `json:"event_type"`
		EventVersion    int       `json:"event_version"`
		Producer        string    `json:"producer"`
		OccurredAt      time.Time `json:"occurred_at"`
		TraceID         string    `json:"trace_id"`
		Engine          string    `json:"engine"`
		TravelMode      string    `json:"travel_mode"`
		DistanceMeters  float64   `json:"distance_meters"`
		DurationSeconds int64     `json:"duration_seconds"`
		Success         bool      `json:"success"`
		FailureCode     string    `json:"failure_code"`
	}{
		Route:           route,
		EventID:         eventID,
		EventType:       eventType,
		EventVersion:    1,
		Producer:        "routing-service",
		OccurredAt:      route.UpdatedAt,
		TraceID:         traceID(ctx),
		Engine:          route.Calculation.Engine,
		TravelMode:      string(route.Options.TravelMode),
		DistanceMeters:  route.Calculation.Summary.DistanceMeters,
		DurationSeconds: route.Calculation.Summary.DurationSeconds,
		Success:         route.CalculationSuccess != nil && *route.CalculationSuccess,
	})

	if err != nil {
		return fmt.Errorf("repository: encode route event: %w", err)
	}

	const query = `INSERT INTO outbox_events(
  id,
  aggregate_id,
  event_type,
  payload
 ) VALUES($1, $2, $3, $4)`

	if _, err = tx.Exec(
		ctx,
		query,
		eventID,
		route.ID,
		eventType,
		payload,
	); err != nil {
		return fmt.Errorf("repository: append route event: %w", err)
	}

	return nil
}

// RecordCalculationFailure сохраняет событие routing.calculation.failed.v1
// в outbox с trace ID и временем завершения расчёта. Требует AggregateID в формате UUID.
func (r *RouteRepo) RecordCalculationFailure(ctx context.Context, failure models.CalculationFailure) error {
	eventID := uuid.New()
	payload, err := json.Marshal(struct {
		models.CalculationFailure
		EventID      uuid.UUID `json:"event_id"`
		EventType    string    `json:"event_type"`
		EventVersion int       `json:"event_version"`
		Producer     string    `json:"producer"`
		OccurredAt   time.Time `json:"occurred_at"`
		TraceID      string    `json:"trace_id"`
		Success      bool      `json:"success"`
	}{
		CalculationFailure: failure,
		EventID:            eventID,
		EventType:          "routing.calculation.failed.v1",
		EventVersion:       1,
		Producer:           "routing-service",
		OccurredAt:         failure.CalculationFinishedAt,
		TraceID:            traceID(ctx),
		Success:            false,
	})

	if err != nil {
		return fmt.Errorf("repository: encode calculation failure: %w", err)
	}

	aggregateID, err := uuid.Parse(failure.AggregateID)

	if err != nil {
		return fmt.Errorf("repository: parse calculation failure aggregate id: %w", err)
	}

	_, err = r.writePool.Exec(ctx, `INSERT INTO outbox_events(id,aggregate_type,aggregate_id,event_type,payload) VALUES($1,$2,$3,$4,$5)`, eventID, failure.AggregateType, aggregateID, "routing.calculation.failed.v1", payload)

	if err != nil {
		return fmt.Errorf("repository: append calculation failure: %w", err)
	}

	return nil
}

// traceID возвращает ID действующего span-контекста либо пустую строку, если его нет.
func traceID(ctx context.Context) string {
	spanContext := trace.SpanContextFromContext(ctx)

	if !spanContext.IsValid() {
		return ""
	}

	return spanContext.TraceID().String()
}

type rowScanner interface {
	// Scan переносит значения строки в dest и возвращает ошибку чтения или преобразования.
	Scan(dest ...any) error
}

// scanRoute читает маршрут и декодирует JSON точек, опций и расчёта.
// Ошибку чтения, включая pgx.ErrNoRows, возвращает без замены.
func scanRoute(row rowScanner) (*models.Route, error) {
	route := new(models.Route)
	var origin []byte
	var destination []byte
	var waypoints []byte
	var options []byte
	var calculation []byte

	if err := row.Scan(
		&route.ID,
		&route.TicketID,
		&route.BrigadeID,
		&route.Status,
		&origin,
		&destination,
		&waypoints,
		&options,
		&calculation,
		&route.Revision,
		&route.CreatedAt,
		&route.UpdatedAt,
	); err != nil {
		return nil, err
	}

	values := []struct {
		data   []byte
		target any
	}{
		{data: origin, target: &route.Origin},
		{data: destination, target: &route.Destination},
		{data: waypoints, target: &route.Waypoints},
		{data: options, target: &route.Options},
		{data: calculation, target: &route.Calculation},
	}
	for _, value := range values {

		if err := json.Unmarshal(value.data, value.target); err != nil {
			return nil, fmt.Errorf("decode route: %w", err)
		}

	}
	return route, nil
}
