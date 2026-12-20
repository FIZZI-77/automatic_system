package repository

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// LockTicketLifecycle сериализует создание маршрута и финальное событие одной заявки.
// Само состояние читается отдельным запросом после установки блокировки (READ COMMITTED).
func LockTicketLifecycle(ctx context.Context, tx pgx.Tx, ticketID string) error {
	const lock = `SELECT pg_advisory_xact_lock(hashtextextended(($1::uuid)::text, 0))`
	if _, err := tx.Exec(ctx, lock, ticketID); err != nil {
		return fmt.Errorf("lock ticket route lifecycle: %w", err)
	}

	return nil
}

// hasFinalEvent проверяет durable inbox, в том числе события, обработанные до обновления.
func hasFinalEvent(ctx context.Context, tx pgx.Tx, ticketID string) (bool, error) {
	const query = `SELECT EXISTS (
		SELECT 1 FROM ticket_inbox_events
		WHERE event_type IN ('ticket.completed', 'ticket.canceled')
		  AND lower(COALESCE(NULLIF(payload->>'ticket_id',''), payload->>'id')) = ($1::uuid)::text
	)`

	var closed bool
	if err := tx.QueryRow(ctx, query, ticketID).Scan(&closed); err != nil {
		return false, fmt.Errorf("read ticket route lifecycle: %w", err)
	}

	return closed, nil
}
