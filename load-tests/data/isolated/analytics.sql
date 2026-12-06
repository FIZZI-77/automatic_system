INSERT INTO analytics.domain_events
    (topic, event_id, event_type, entity_id, ticket_id, department_id, priority, status, payload, occurred_at, version)
SELECT 'tickets.events.v1', concat('create-', toString(number)), 'ticket.created', toString(number), toString(number),
       toString(number % 20), 'MEDIUM', 'NEW', '{}', now64(3), 1
FROM numbers({rows:UInt64});
