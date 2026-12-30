package repository

import (
	"context"
	"errors"
	"fmt"

	"dispatch/models"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const cleanupEligible = `(
	release_pending
	OR (route_cleanup_id IS NOT NULL AND status <> 'CONFIRMING')
	OR (status IN ('PENDING', 'RESERVED', 'CONFIRMING') AND expires_at <= now())
)`

// Expire атомарно выдаёт непересекающиеся партии; после сбоя реплики срок владения
// истечёт. Маркер нужен также под advisory lock: старый исполнитель может опоздать.
func (r *Repository) Expire(ctx context.Context, limit int) ([]*models.Operation, error) {
	if limit <= 0 {
		limit = 100
	}

	const query = `
		WITH settled AS (
			UPDATE dispatch_operations
			SET cleanup_claim = NULL, cleanup_next_at = NULL, cleanup_attempts = 0,
			    cleanup_last_error = NULL, cleanup_failed_at = NULL
			WHERE cleanup_claim IS NOT NULL AND cleanup_next_at <= now()
			  AND NOT ` + cleanupEligible + `
		), due AS (
			SELECT id
			FROM dispatch_operations
			WHERE cleanup_review_reason IS NULL
			  AND (cleanup_next_at IS NULL OR cleanup_next_at <= now())
			  AND ` + cleanupEligible + `
			ORDER BY cleanup_next_at NULLS FIRST, updated_at, id
			LIMIT $1 FOR UPDATE SKIP LOCKED
		), claimed AS (
			UPDATE dispatch_operations
			SET cleanup_claim = $2, cleanup_next_at = now() + interval '2 minutes'
			WHERE id IN (SELECT id FROM due)
			RETURNING *
		)
		SELECT ` + operationFields + ` FROM claimed
	`

	rows, err := r.writeDB.Query(ctx, query, limit, uuid.New())
	if err != nil {
		return nil, fmt.Errorf("claim dispatch cleanup: %w", err)
	}

	defer rows.Close()
	result := make([]*models.Operation, 0)

	for rows.Next() {
		op, err := scan(rows)
		if err != nil {
			return nil, err
		}

		result = append(result, op)
	}

	return result, rows.Err()
}

// ClaimedCleanup сверяет свежесть заявки на обработку в primary уже под
// межрепличной блокировкой. При смене владельца старый исполнитель ничего не вызывает.
func (r *Repository) ClaimedCleanup(ctx context.Context, id, claim uuid.UUID) (*models.Operation, error) {
	const query = baseSelect + `
		WHERE id = $1 AND cleanup_claim = $2 AND cleanup_next_at > clock_timestamp()
		  AND cleanup_review_reason IS NULL AND ` + cleanupEligible

	op, err := scan(r.writeDB.QueryRow(ctx, query, id, claim))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, models.ErrNotFound
	}

	return op, err
}

// ReleaseSettledClaim убирает собственную устаревшую выдачу, если за время ожидания
// foreground уже завершил работу. В случае падения обработчика это сделает Expire.
func (r *Repository) ReleaseSettledClaim(ctx context.Context, id, claim uuid.UUID) error {
	const query = `
		UPDATE dispatch_operations
		SET cleanup_claim = NULL, cleanup_next_at = NULL, cleanup_attempts = 0,
		    cleanup_last_error = NULL, cleanup_failed_at = NULL
		WHERE id = $1 AND cleanup_claim = $2 AND NOT ` + cleanupEligible

	_, err := r.writeDB.Exec(ctx, query, id, claim)
	return err
}

// FinishCleanup записывает исход именно своего claim, не меняя бизнес-статус.
// Временные сбои повторяются через 15, 30, 60 секунд и далее до 15 минут.
// После десятой ошибки операция остаётся заблокированной до ручной сверки.
func (r *Repository) FinishCleanup(ctx context.Context, id, claim uuid.UUID, failure, review string) error {
	const query = `
		UPDATE dispatch_operations
		SET cleanup_claim = NULL,
		    cleanup_attempts = CASE WHEN $3 = '' THEN 0 ELSE cleanup_attempts + 1 END,
		    cleanup_review_reason = CASE
		        WHEN $4 <> '' THEN $4
		        WHEN $3 <> '' AND cleanup_attempts >= 9 THEN 'RETRY_BUDGET_EXHAUSTED'
		    END,
		    cleanup_next_at = CASE
		        WHEN $3 <> '' AND $4 = '' AND cleanup_attempts < 9
		        THEN clock_timestamp() + make_interval(secs => LEAST(900, 15 * (1 << LEAST(cleanup_attempts, 6))))
		    END,
		    cleanup_last_error = NULLIF($3, ''),
		    cleanup_failed_at = CASE WHEN $3 <> '' THEN clock_timestamp() END
		WHERE id = $1 AND cleanup_claim = $2
	`

	_, err := r.writeDB.Exec(ctx, query, id, claim, failure, review)
	if err != nil {
		return fmt.Errorf("finish dispatch cleanup claim: %w", err)
	}

	return nil
}
