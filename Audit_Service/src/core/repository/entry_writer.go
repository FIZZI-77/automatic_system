package repository

import (
	"context"
	"encoding/json"
	"fmt"

	"audit/models"

	"github.com/jackc/pgx/v5/pgxpool"
)

type EntryWriterRepoStruct struct{ db *pgxpool.Pool }

// NewEntryWriterRepoStruct создаёт хранилище записи аудита с пулом db.
func NewEntryWriterRepoStruct(db *pgxpool.Pool) *EntryWriterRepoStruct {
	return &EntryWriterRepoStruct{db: db}
}

// Store маскирует чувствительные поля payload и сохраняет событие с метаданными.
// Автора берёт из явных полей действия, но не из user_id владельца. Повторную пару
// topic–event_id пропускает без ошибки. Возвращает ошибки сериализации или базы.
func (r *EntryWriterRepoStruct) Store(ctx context.Context, event models.Event) error {
	data, err := json.Marshal(sanitize(event.Payload))

	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}

	actorID := eventActor(event)
	entityType, entityID := eventEntity(event)
	requestID := metadataValue(event.Headers, event.Payload, "request_id", "x-request-id")
	traceID := metadataValue(event.Headers, event.Payload, "trace_id", "traceparent")
	occurred := eventTime(event)

	const insert = `
		INSERT INTO audit_entries(event_id, topic, action, actor_id, entity_type, entity_id, request_id, trace_id, data, occurred_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (topic, event_id) DO NOTHING`

	_, err = r.db.Exec(ctx, insert,
		event.ID,
		event.Topic,
		event.Type,
		actorID,
		entityType,
		entityID,
		requestID,
		traceID,
		data,
		occurred,
	)
	return err
}
