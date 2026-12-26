-- Counts distinct *cards* by the creation event in [from, to); never counts actual trips.
-- Parameters are UTC timestamps (for example 2026-12-01 00:00:00).
WITH
    JSONExtractString(payload, 'dispatch_kind') AS kind,
    JSONExtractString(payload, 'ticket_type') AS card_type,
    JSONHas(payload, 'dispatch_required') AS eligibility_known
SELECT
    department_id,
    uniqExact(ticket_id) AS created_cards,
    uniqExactIf(ticket_id, kind = 'REPORT') AS incoming_reports,
    uniqExactIf(ticket_id, card_type = 'INCIDENT') AS incident_cards,
    uniqExactIf(ticket_id, eligibility_known AND JSONExtractBool(payload, 'dispatch_required')) AS actionable_jobs,
    uniqExactIf(ticket_id, NOT eligibility_known) AS unknown_work_eligibility
FROM analytics.domain_events_projection_v1 FINAL
WHERE projection_eligible
  AND topic = 'tickets.events.v1'
  AND event_type = 'ticket.created'
  AND ticket_id != ''
  AND occurred_at >= parseDateTime64BestEffort({from_utc:String}, 3, 'UTC')
  AND occurred_at < parseDateTime64BestEffort({to_utc:String}, 3, 'UTC')
GROUP BY department_id
ORDER BY department_id;
