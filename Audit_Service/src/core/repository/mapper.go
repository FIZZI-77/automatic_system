package repository

import (
	"encoding/json"
	"strings"
	"time"

	"audit/models"

	"github.com/google/uuid"
)

type row interface {
	// Scan переносит значения строки в переданные указатели и возвращает ошибку преобразования или чтения.
	Scan(...any) error
}

// scanEntry читает поля записи аудита и декодирует JSON в Data.
// Ошибки Scan, включая отсутствие строки, и декодирования возвращает без замены.
func scanEntry(r row) (*models.Entry, error) {
	entry := new(models.Entry)
	var data []byte

	if err := r.Scan(&entry.ID, &entry.EventID, &entry.Topic, &entry.Action, &entry.ActorID, &entry.EntityType, &entry.EntityID, &entry.RequestID, &entry.TraceID, &data, &entry.OccurredAt, &entry.RecordedAt); err != nil {
		return nil, err
	}

	if err := json.Unmarshal(data, &entry.Data); err != nil {
		return nil, err
	}

	return entry, nil
}

// scanEntryWithTotal читает запись аудита и записывает оконный счётчик в total,
// затем декодирует Data. total должен быть ненулевым указателем.
func scanEntryWithTotal(r row, total *int64) (*models.Entry, error) {
	entry := new(models.Entry)
	var data []byte

	if err := r.Scan(&entry.ID, &entry.EventID, &entry.Topic, &entry.Action, &entry.ActorID, &entry.EntityType, &entry.EntityID, &entry.RequestID, &entry.TraceID, &data, &entry.OccurredAt, &entry.RecordedAt, total); err != nil {
		return nil, err
	}

	if err := json.Unmarshal(data, &entry.Data); err != nil {
		return nil, err
	}

	return entry, nil
}

// eventActor не подменяет исполнителя команды автором карточки.
// Для старого события без данных об исполнителе в журнале сохраняется NULL.
func eventActor(event models.Event) *uuid.UUID {
	return uuidValue(event.Payload,
		"actor_id",
		"actor_user_id",
		"changed_by",
		"assigned_by",
		"completed_by",
		"canceled_by",
	)
}

// eventEntity определяет предмет события по явным метаданным outbox. Для старых
// записей использует ID самой сущности, а не случайный контекст (например, ведомство).
func eventEntity(event models.Event) (*string, *string) {
	kind := stringValue(event.Payload, "entity_type", "aggregate_type", "resource_type")
	if kind == "" {
		kind = strings.TrimSpace(event.Headers["aggregate_type"])
	}
	if kind == "" {
		kind = strings.TrimSuffix(strings.Split(event.Type, ".")[0], "s")
	}

	id := stringValue(event.Payload, "entity_id", "aggregate_id")
	if id == "" && event.Headers["aggregate_type"] != "" {
		id = strings.TrimSpace(event.AggregateKey)
	}
	if id == "" {
		id = stringValue(event.Payload, kind+"_id", "id")
	}

	return pointer(kind), pointer(id)
}

// eventTime отдаёт предпочтение времени действия. Для старых событий изменения
// никогда не использует дату создания предмета: без бизнес-метки остаётся время Kafka.
func eventTime(event models.Event) time.Time {
	keys := []string{"occurred_at", "updated_at"}
	if strings.HasSuffix(event.Type, ".created") {
		keys = []string{"occurred_at", "created_at"}
	}

	for _, key := range keys {
		value := stringValue(event.Payload, key)
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return parsed
		}
	}

	if !event.Timestamp.IsZero() {
		return event.Timestamp
	}

	return time.Now().UTC()
}

// uuidValue разбирает первое непустое строковое значение среди keys как UUID.
// Отсутствие значения или неверный UUID возвращает как nil.
func uuidValue(data map[string]any, keys ...string) *uuid.UUID {
	id, err := uuid.Parse(stringValue(data, keys...))

	if err != nil {
		return nil
	}

	return &id
}

// metadataValue возвращает первое непустое значение среди keys из headers, обрезая
// пробелы; затем ищет в data. Если значений нет, возвращает nil.
func metadataValue(headers map[string]string, data map[string]any, keys ...string) *string {
	for _, key := range keys {

		if value := strings.TrimSpace(headers[key]); value != "" {
			return &value
		}

	}
	return pointer(stringValue(data, keys...))
}

// stringValue возвращает первое непустое строковое поле в порядке keys.
// Проверяет непустоту без крайних пробелов, но возвращает исходную строку.
func stringValue(data map[string]any, keys ...string) string {
	for _, key := range keys {

		if value, ok := data[key].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}

	}
	return ""
}

// pointer возвращает указатель на исходную строку либо nil, если она состоит из пробелов или пуста.
func pointer(value string) *string {

	if strings.TrimSpace(value) == "" {
		return nil
	}

	return &value
}
