INSERT INTO user_profiles (user_id, full_name)
SELECT gen_random_uuid(), 'Synthetic resident ' || n
FROM generate_series(1, :rows) AS n;
