INSERT INTO brigades (department_id, name, status)
SELECT md5('department-' || n % 20)::uuid, 'Synthetic brigade ' || n, 'AVAILABLE'
FROM generate_series(1, :rows) AS n;
