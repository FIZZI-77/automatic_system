-- +goose Up
-- Поиск терминального события используется также для заявок, закрытых до обновления.
CREATE INDEX IF NOT EXISTS routing_final_ticket_idx
    ON ticket_inbox_events ((lower(COALESCE(NULLIF(payload->>'ticket_id',''), payload->>'id'))))
    WHERE event_type IN ('ticket.completed','ticket.canceled');

-- +goose Down
DROP INDEX IF EXISTS routing_final_ticket_idx;
