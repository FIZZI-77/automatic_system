-- +goose Up
ALTER TABLE brigades ADD COLUMN dispatch_operation_id UUID;

CREATE TABLE brigade_dispatch_releases (
    operation_id UUID PRIMARY KEY,
    released_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE brigade_dispatch_releases;
ALTER TABLE brigades DROP COLUMN dispatch_operation_id;
