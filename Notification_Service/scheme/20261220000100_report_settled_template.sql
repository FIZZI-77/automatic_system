-- +goose Up
INSERT INTO notification_templates (event_type, channel, subject, body)
VALUES ('ticket.report_settled', 'IN_APP', 'Есть результат по вашему сообщению', 'Откройте сообщение {{ticket_id}}, чтобы посмотреть результат рассмотрения.')
ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM notification_templates WHERE channel='IN_APP' AND event_type='ticket.report_settled'
  AND subject='Есть результат по вашему сообщению';
