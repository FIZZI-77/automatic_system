INSERT INTO ticket_categories (id, code, name)
VALUES ('20000000-0000-4000-8000-000000000001', 'isolated-load', 'Isolated capacity test');

INSERT INTO tickets (id, department_id, user_id, title, description, category_id, priority, status, address, latitude, longitude)
SELECT gen_random_uuid(), md5('department-' || n % 20)::uuid, md5('resident-' || n % 100)::uuid,
       'Synthetic ticket ' || n, 'Isolated capacity test', '20000000-0000-4000-8000-000000000001',
       'MEDIUM', 'NEW', 'Synthetic address', 55.76, 37.61
FROM generate_series(1, :rows) AS n;
