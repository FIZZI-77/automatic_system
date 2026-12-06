BEGIN;
DELETE FROM sla_rules;

INSERT INTO sla_rules (name, department_id, category_id, response_seconds, resolution_seconds)
SELECT 'Synthetic SLA rule ' || n, md5('department-' || n % 20)::uuid, md5('category-' || n)::uuid, 900, 3600
FROM generate_series(1, :rows) AS n;
COMMIT;
