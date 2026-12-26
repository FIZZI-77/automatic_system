# Routing Service development

## Контракт пересчёта и порядок транзакций

`LockTicketLifecycle` ставится до чтения терминальной записи inbox и до записи маршрута; обработчик финального события берёт тот же ключ. Проверка выполняется отдельным запросом с новым snapshot READ COMMITTED. Старые ещё не прочитанные `ticket.status_changed` со статусами `DONE` и `CANCELED` обрабатываются как завершение и отмена; в inbox они сохраняются под каноническими типами `ticket.completed` и `ticket.canceled`. Уже подтверждённые старым кодом Kafka-сообщения автоматически не воспроизводятся и не восстанавливают историю. Изменения расчёта требуют исходной ревизии и открытого статуса. В сохранённом JSON расчёта `completed_waypoints` — монотонный счётчик исходных остановок; это не количество, которое надо прибавить при повторном запросе. [Примеры внешнего контракта](README.md#закрытая-заявка-новая-цель-и-остановки).

The domain service depends on two abstractions:

- `RoutingEngine` calculates routes and matrices.
- `RouteRepository` persists routes and route events.

Valhalla-specific JSON is isolated in `src/infrastructure/valhalla`. PostgreSQL code is isolated in `src/core/repository`.

A route status follows these transitions:

```text
PLANNED -> ACTIVE -> COMPLETED
    \          \-> CANCELLED
     \------------> CANCELLED
```

Routing Service does not assign brigades. Dispatch Service owns assignment and passes the selected ticket and brigade to Routing Service.
