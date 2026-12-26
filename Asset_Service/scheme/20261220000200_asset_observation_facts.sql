-- +goose Up
-- Кэш риска действителен только после последнего изменения входных фактов.
ALTER TABLE assets ADD COLUMN risk_facts_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE failure_predictions ADD COLUMN facts_revision bigint NOT NULL DEFAULT -1;
ALTER TABLE asset_inspections ADD COLUMN plan_id uuid REFERENCES maintenance_plans(id);
CREATE UNIQUE INDEX asset_inspection_plan_occurrence_uq
    ON asset_inspections(plan_id, inspected_at) WHERE plan_id IS NOT NULL;

-- +goose Down
DROP INDEX asset_inspection_plan_occurrence_uq;
ALTER TABLE asset_inspections DROP COLUMN plan_id;
ALTER TABLE failure_predictions DROP COLUMN facts_revision;
ALTER TABLE assets DROP COLUMN risk_facts_revision;
