-- +goose Up
ALTER TABLE notifications ADD COLUMN superseded BOOLEAN NOT NULL DEFAULT FALSE;

-- A resident request and its automatically created incident share the source
-- transaction timestamp. Keep the resident request visible and preserve delivery history.
UPDATE notifications AS parent_notification
SET superseded = TRUE
FROM event_inbox AS parent_event, event_inbox AS child_event, notifications AS child_notification
WHERE parent_notification.event_id = parent_event.event_id
  AND child_notification.event_id = child_event.event_id
  AND parent_notification.user_id = child_notification.user_id
  AND parent_event.event_type = 'ticket.created'
  AND child_event.event_type = 'ticket.created'
  AND parent_event.payload->>'ticket_type' = 'INCIDENT'
  AND child_event.payload->>'ticket_type' = 'REQUEST'
  AND parent_event.payload->>'ticket_id' = child_event.payload->>'incident_id'
  AND parent_event.payload->>'created_at' = child_event.payload->>'created_at'
  AND parent_event.payload->>'user_id' = child_event.payload->>'user_id';

-- +goose Down
ALTER TABLE notifications DROP COLUMN superseded;
