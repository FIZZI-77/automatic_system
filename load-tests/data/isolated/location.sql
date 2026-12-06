INSERT INTO position_history (event_id, device_id, vehicle_id, brigade_id, sequence, latitude, longitude, recorded_at)
SELECT gen_random_uuid(), 'synthetic-device', '40000000-0000-4000-8000-000000000002',
       '40000000-0000-4000-8000-000000000003', n, 55.76, 37.61,
       timestamptz '2026-01-01 00:00+00' + n * interval '1 millisecond'
FROM generate_series(1, :rows) AS n;
