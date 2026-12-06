-- +goose Up
ALTER TABLE dispatch_operations ADD COLUMN reservation_owned BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE dispatch_operations ADD COLUMN route_cleanup_id UUID;
CREATE INDEX dispatch_route_cleanup_idx ON dispatch_operations(updated_at, id) WHERE route_cleanup_id IS NOT NULL;

-- +goose Down
DROP INDEX dispatch_route_cleanup_idx;
ALTER TABLE dispatch_operations DROP COLUMN route_cleanup_id;
ALTER TABLE dispatch_operations DROP COLUMN reservation_owned;
