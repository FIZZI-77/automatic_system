-- +goose Up
ALTER TABLE brigades ADD COLUMN dispatch_ticket_id UUID;

CREATE INDEX ticket_inbox_terminal_ticket_idx ON ticket_inbox_events
    ((COALESCE(payload->>'ticket_id', payload->>'id')))
    WHERE event_type IN ('ticket.completed', 'ticket.canceled');

UPDATE brigades b
SET dispatch_ticket_id = p.ticket_id
FROM brigade_route_projection p
WHERE b.id = p.brigade_id
  AND b.dispatch_operation_id IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM brigade_status_history h
    WHERE h.brigade_id = b.id
      AND h.reason = 'dispatch reservation: ' || b.dispatch_operation_id::text
      AND p.source_updated_at >= h.created_at AT TIME ZONE 'UTC'
  );

-- Clear only reservations linked to a ticket with a recorded terminal event.
WITH stale AS (
    SELECT b.id, b.dispatch_operation_id FROM brigades b
    WHERE b.status = 'AVAILABLE' AND b.dispatch_operation_id IS NOT NULL
      AND EXISTS (
        SELECT 1 FROM ticket_inbox_events t
        WHERE t.event_type IN ('ticket.completed', 'ticket.canceled')
          AND COALESCE(t.payload->>'ticket_id', t.payload->>'id') = b.dispatch_ticket_id::text
          AND t.payload->>'brigade_id' = b.id::text
      )
), cleared AS (
    UPDATE brigades b SET dispatch_operation_id = NULL, dispatch_ticket_id = NULL
    FROM stale WHERE b.id = stale.id
    RETURNING stale.dispatch_operation_id
)
INSERT INTO brigade_dispatch_releases (operation_id)
SELECT dispatch_operation_id FROM cleared ON CONFLICT DO NOTHING;

-- +goose Down
DROP INDEX ticket_inbox_terminal_ticket_idx;
ALTER TABLE brigades DROP COLUMN dispatch_ticket_id;
