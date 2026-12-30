-- +goose Up
ALTER TABLE dispatch_operations
    ADD COLUMN cleanup_claim uuid,
    ADD COLUMN cleanup_next_at timestamptz,
    ADD COLUMN cleanup_attempts integer NOT NULL DEFAULT 0 CHECK (cleanup_attempts >= 0),
    ADD COLUMN cleanup_last_error text,
    ADD COLUMN cleanup_failed_at timestamptz,
    ADD COLUMN cleanup_review_reason text;

-- Business state and both unique reservation indexes stay unchanged during retries/review.
CREATE INDEX dispatch_cleanup_schedule_idx
    ON dispatch_operations (cleanup_next_at NULLS FIRST, updated_at, id)
    WHERE cleanup_review_reason IS NULL
      AND (release_pending OR route_cleanup_id IS NOT NULL OR status IN ('PENDING', 'RESERVED', 'CONFIRMING'));

CREATE INDEX dispatch_cleanup_claim_expiry_idx ON dispatch_operations (cleanup_next_at)
    WHERE cleanup_claim IS NOT NULL;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM dispatch_operations WHERE cleanup_review_reason IS NOT NULL
               OR cleanup_attempts > 0 OR cleanup_claim IS NOT NULL) THEN
        RAISE EXCEPTION 'stop cleanup workers and reconcile outstanding cleanup attempts before rollback';
    END IF;
END $$;
-- +goose StatementEnd
DROP INDEX dispatch_cleanup_claim_expiry_idx;
DROP INDEX dispatch_cleanup_schedule_idx;
ALTER TABLE dispatch_operations
    DROP COLUMN cleanup_review_reason, DROP COLUMN cleanup_failed_at, DROP COLUMN cleanup_last_error,
    DROP COLUMN cleanup_attempts, DROP COLUMN cleanup_next_at, DROP COLUMN cleanup_claim;
