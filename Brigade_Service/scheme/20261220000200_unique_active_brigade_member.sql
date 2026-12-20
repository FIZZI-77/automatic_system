-- +goose Up
-- Предпроверка: SELECT user_id, count(*) FROM brigade_members WHERE active
-- GROUP BY user_id HAVING count(*) > 1. Не выбираем «правильную» бригаду автоматически:
-- при исторических дублях миграция останавливается и ждёт предметной сверки.
CREATE UNIQUE INDEX brigade_members_one_active_user_uidx
    ON brigade_members(user_id) WHERE active;

-- +goose Down
DROP INDEX brigade_members_one_active_user_uidx;
