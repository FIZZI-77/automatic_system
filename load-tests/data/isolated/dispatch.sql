INSERT INTO dispatch_operations (ticket_id, brigade_id, mode, status, requested_by, expires_at)
SELECT gen_random_uuid(), md5('brigade-' || n % 30)::uuid, 'MANUAL', 'ASSIGNED',
       '40000000-0000-4000-8000-000000000001', now() + interval '1 day'
FROM generate_series(1, :rows) AS n;
