-- +goose Up
ALTER TABLE outbox_events DROP CONSTRAINT chk_outbox_status;
ALTER TABLE outbox_events ADD CONSTRAINT chk_outbox_status
    CHECK (status IN ('PENDING','PROCESSING','SENT','FAILED','DEAD'));
CREATE INDEX idx_ticket_outbox_unsent ON outbox_events (status, created_at) WHERE status <> 'SENT';

-- +goose Down
DROP INDEX idx_ticket_outbox_unsent;
UPDATE outbox_events SET status='FAILED' WHERE status='DEAD';
ALTER TABLE outbox_events DROP CONSTRAINT chk_outbox_status;
ALTER TABLE outbox_events ADD CONSTRAINT chk_outbox_status
    CHECK (status IN ('PENDING','PROCESSING','SENT','FAILED'));
