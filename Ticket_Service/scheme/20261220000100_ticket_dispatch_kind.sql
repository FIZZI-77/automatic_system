-- +goose Up
-- Existing rows keep their original workflow; historical reports are not guessed.
ALTER TABLE tickets ADD COLUMN dispatch_kind text NOT NULL DEFAULT 'LEGACY';
ALTER TABLE tickets ADD CONSTRAINT tickets_dispatch_kind_check
    CHECK (dispatch_kind IN ('LEGACY', 'REPORT', 'WORK_PART', 'INCIDENT_WORK', 'SUMMARY'));
ALTER TABLE tickets ADD CONSTRAINT ticket_dispatch_kind_type CHECK (
    dispatch_kind = 'LEGACY' OR
    (ticket_type = 'REQUEST' AND dispatch_kind IN ('REPORT','WORK_PART')) OR
    (ticket_type = 'INCIDENT' AND dispatch_kind IN ('INCIDENT_WORK','SUMMARY'))
);

-- +goose Down
ALTER TABLE tickets DROP CONSTRAINT ticket_dispatch_kind_type;
ALTER TABLE tickets DROP CONSTRAINT tickets_dispatch_kind_check;
ALTER TABLE tickets DROP COLUMN dispatch_kind;
