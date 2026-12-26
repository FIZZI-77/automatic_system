-- +goose Up
-- Результат формирования направляется инициатору; итоговое состояние хранит Ticket.
INSERT INTO notification_templates (event_type, channel, subject, body)
SELECT outcome.event_type, delivery.channel, outcome.subject, outcome.body
FROM (VALUES
    ('ticket.completion_report.generated.v1', 'Акт сформирован', 'PDF сформирован. Откройте заявку {{ticket_id}}, чтобы проверить состояние акта.'),
    ('ticket.completion_report.failed.v1', 'Не удалось сформировать акт', 'Откройте заявку {{ticket_id}}, чтобы проверить состояние акта.')
) AS outcome(event_type, subject, body)
CROSS JOIN (VALUES ('IN_APP'), ('EMAIL'), ('PUSH')) AS delivery(channel)
ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM notification_templates
WHERE channel IN ('IN_APP', 'EMAIL', 'PUSH') AND (event_type, subject, body) IN (
    ('ticket.completion_report.generated.v1', 'Акт сформирован', 'PDF сформирован. Откройте заявку {{ticket_id}}, чтобы проверить состояние акта.'),
    ('ticket.completion_report.failed.v1', 'Не удалось сформировать акт', 'Откройте заявку {{ticket_id}}, чтобы проверить состояние акта.')
);
