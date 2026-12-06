INSERT INTO routes (ticket_id, brigade_id, status, origin, destination, options, calculation)
SELECT gen_random_uuid(), md5('brigade-' || n % 30)::uuid, 'COMPLETED',
       '{"latitude":55.75,"longitude":37.61}', '{"latitude":55.76,"longitude":37.62}',
       '{"travel_mode":"AUTO"}', '{"distance_meters":2500,"duration_seconds":350}'
FROM generate_series(1, :rows) AS n;
