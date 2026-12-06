-- +goose Up
ALTER TABLE ticket_slas ADD COLUMN next_check_at TIMESTAMPTZ;

-- +goose StatementBegin
CREATE FUNCTION schedule_ticket_sla_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    warning_fraction double precision;
    response_check TIMESTAMPTZ;
    resolution_check TIMESTAMPTZ;
BEGIN
    IF NEW.status <> 'ACTIVE' THEN
        NEW.next_check_at := NULL;
        RETURN NEW;
    END IF;

    SELECT warning_percent / 100.0 INTO warning_fraction FROM sla_rules WHERE id = NEW.rule_id;
    IF NEW.responded_at IS NULL AND NOT NEW.response_breached THEN
        response_check := CASE WHEN NEW.response_warning_sent
            THEN NEW.response_deadline + interval '1 microsecond'
            ELSE NEW.ticket_created_at + (NEW.response_deadline - NEW.ticket_created_at) * warning_fraction END;
    END IF;
    IF NOT NEW.resolution_breached THEN
        resolution_check := CASE WHEN NEW.resolution_warning_sent
            THEN NEW.resolution_deadline + interval '1 microsecond'
            ELSE NEW.ticket_created_at + (NEW.resolution_deadline - NEW.ticket_created_at) * warning_fraction END;
    END IF;
    NEW.next_check_at := LEAST(response_check, resolution_check);
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER ticket_sla_schedule_check
    BEFORE INSERT OR UPDATE ON ticket_slas
    FOR EACH ROW EXECUTE FUNCTION schedule_ticket_sla_check();

UPDATE ticket_slas SET next_check_at = NULL WHERE status = 'ACTIVE';

CREATE INDEX ticket_slas_next_check_idx ON ticket_slas (next_check_at, id)
    WHERE status = 'ACTIVE' AND next_check_at IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION reschedule_sla_rule_checks() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE ticket_slas SET next_check_at = NULL WHERE rule_id = NEW.id AND status = 'ACTIVE';
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER sla_rule_reschedule_checks
    AFTER UPDATE OF warning_percent ON sla_rules
    FOR EACH ROW WHEN (OLD.warning_percent IS DISTINCT FROM NEW.warning_percent)
    EXECUTE FUNCTION reschedule_sla_rule_checks();

-- +goose Down
DROP TRIGGER sla_rule_reschedule_checks ON sla_rules;
DROP FUNCTION reschedule_sla_rule_checks();
DROP INDEX ticket_slas_next_check_idx;
DROP TRIGGER ticket_sla_schedule_check ON ticket_slas;
DROP FUNCTION schedule_ticket_sla_check();
ALTER TABLE ticket_slas DROP COLUMN next_check_at;
