INSERT INTO users (email, username, password_hash, email_verified)
VALUES ('benchmark@example.test', 'isolated_bench', crypt('IsolatedLoadFixture7!', gen_salt('bf', 10)), true);

INSERT INTO user_roles (user_id, role_id)
SELECT users.id, roles.id FROM users CROSS JOIN roles
WHERE users.email = 'benchmark@example.test' AND roles.name = 'user';
