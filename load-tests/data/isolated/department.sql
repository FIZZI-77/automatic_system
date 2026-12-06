INSERT INTO departments (id, name, description)
SELECT gen_random_uuid(), 'Synthetic department ' || n, 'Isolated capacity test'
FROM generate_series(1, :rows) AS n;
