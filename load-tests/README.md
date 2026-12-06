# Нагрузочное тестирование и планирование производительности Automatic System

Framework работает с текущим кодом рабочего дерева. Числа производительности в репозитории не зашиты: до реального запуска результат — `N/A / not measured`. Измеренные и экстраполированные значения сохраняются раздельно.

## Требования

- Go версии из `go.work`, k6, Node.js (только детерминированный генератор fixtures), PowerShell 7 или Bash.
- Развёрнутый test environment Automatic System и доступ к Gateway/Prometheus.
- Для прямых gRPC-прогонов — ghz и текущий checkout `automatic-system-contracts`.
- Для Kubernetes profile — `kubectl` с явно выбранным test namespace.

Установка: `winget install k6.k6`, `go install github.com/bojand/ghz/cmd/ghz@latest`.

## Быстрый запуск в PowerShell

```powershell
$env:LOAD_USER_EMAIL='load@example.invalid'
$env:LOAD_USER_PASSWORD='test-only-password'
$env:DEMO_PASSWORD = Read-Host 'Demo password'
$env:ACCESS_TOKEN='...'
$env:TICKET_ID='00000000-0000-0000-0000-000000000000'
$env:BRIGADE_ID='00000000-0000-0000-0000-000000000000'
$env:VEHICLE_ID='00000000-0000-0000-0000-000000000000'
./load-tests/scripts/run.ps1 -Scenario gateway -Rates '100,250,500'
```

Перед запуском `load-tests/k8s/services-parallel-job.yaml` создайте секрет в тестовом namespace:

```powershell
kubectl -n automatic-system create secret generic demo-credentials `
  --from-literal=password="$env:DEMO_PASSWORD" `
  --dry-run=client -o yaml | kubectl apply -f -
```

Записывающие сценарии требуют `$env:LOAD_TEST_ALLOW_DESTRUCTIVE='true'`; цель с `prod/production` в имени блокируется. Флаг не даёт права очищать реальные данные. Fixtures создаются детерминированно: `./load-tests/scripts/prepare.ps1 -Seed 77 -Count 100`.

## Поэтапная нагрузка на отдельные сервисы

`run-isolated.ps1` запускает выбранные сервисы по очереди. Для каждого он
собирает текущий код, поднимает свой Compose-проект с сервисом и зависимостями
выбранной операции, применяет схему хранилища и загружает синтетические данные.
После прогона удаляет контейнеры и временные тома этого проекта. Нагрузка идёт
по gRPC через loopback. Нужны Docker Compose, Go, Goose и k6 с поддержкой gRPC.

```powershell
# Department → Ticket, три ступени на каждый сервис
.\load-tests\scripts\run-isolated.ps1

# Короткая проверка только Ticket
.\load-tests\scripts\run-isolated.ps1 -Service ticket -Rates '5,15,30' -Rows 10000 -Warmup '4s' -Measurement '15s' -Stabilization '4s'
```

Для адаптивного прогона укажите возрастающие ступени до 1000 запросов/с:

```powershell
.\load-tests\scripts\run-isolated.ps1 -Service ticket,dispatch,auth,location,analytics,brigade,routing,sla,profile,department -Adaptive -Rates '100,300,600,1000'
```

При нарушении порогов k6 или двух последовательных выборках с высокой загрузкой
CPU хоста либо нехваткой RAM частота снижается. Есть до трёх пониженных попыток
между последней пройденной и первой непройденной ступенями. Если k6 завершился
до сохранения метрик, результат этой попытки остаётся без значений.

Доступны следующие операции:

| Сервис | Операция |
|---|---|
| Auth | Вход тестового аккаунта с bcrypt и созданием сессии |
| Department, Ticket, Profile, Brigade | Чтение первой страницы |
| Dispatch, Routing, SLA | Список операций, маршрутов и правил соответственно |
| Location | Чтение истории координат из PostgreSQL с запущенным Redis |
| Analytics | Сводка заявок по синтетическим событиям в ClickHouse |

Контракты берутся из версий, закреплённых в Go-модулях. Перед нагрузкой k6
проверяет ответ операции на синтетических данных. Для списков и сводки проверяется
ожидаемое количество строк, для Auth проверяется наличие токена.

В `load-tests/results/isolated/` сохраняются `suite.json`, показатели по ступеням
в `stages.json` и выборки CPU/RAM сервиса, его зависимостей и хоста в `containers.jsonl`.
В `suite.json` также сохраняются попытки по каждой частоте, лучшая пройденная
ступень и, где применимо, размер outbox до и после прогона. Пропущенные итерации
k6 учитываются отдельно от ошибок RPC. Короткие замеры показывают прохождение
ступеней на конкретном компьютере. Для оценки назначения Dispatch, расчёта
маршрутов Valhalla, записи GPS, Kafka lag и распределения нагрузки по Citus нужны
соответствующие сценарии.

## Методика

Нагрузка задаётся частотой старта итераций `constant-arrival-rate`. Для каждой ступени `stages.json` содержит целевую частоту, завершённые и пропущенные итерации, успешные бизнес-операции/с, p95/p99, количество и долю ошибок. На каждом маршруте указана фактическая доля операций. Скорость рассчитывается по окну старта итераций `measurement`; начатые в этом окне операции могут завершиться в течение ограниченного времени на стабилизации. Запросы истории GPS учитываются как отдельная проверка и исключены из скорости записи. Настройки: `K6_RATES`, `K6_WARMUP`, `K6_MEASUREMENT`, `K6_STABILIZATION`, `K6_SEGMENT_SECONDS`.

Окна короче 60 секунд и запуски с `-Smoke` подходят для проверки маршрутов и fixtures. `run-local-suite.ps1` всегда создаёт smoke-результаты. Используйте `-DedicatedTestStand` только на выделенном кластере: suite временно заменяет образ Gateway и меняет настройку rate limit. Для одного профиля через существующий Gateway используйте `run.ps1`.

Для вердикта `sustainable` нужны полное окно замера, выполненные SLO, измеренные CPU/RAM и счётчики OOM/restart. Отсутствие обязательного значения, включая p99 или долю ошибок, даёт `insufficient data`. Для профилей записи событий, Analytics и интеграционных профилей требуется замер Kafka lag. Для GPS дополнительно требуется изменение очереди записи истории. Дополнительные обязательные источники можно задать в `thresholds.required_metrics` именами `kafka_lag_slope`, `queue_slope`, `pgbouncer_waiting_slope` или ключами из `backlog_slopes`. Нули допустимы только как наблюдения. При наличии подтверждённых нарушений и полного набора метрик ступень получает вердикт `failed`. Knee рассчитывается по изменению наклона p95 относительно наблюдаемой скорости.

## Сценарии

- **Auth Refresh.** `auth-refresh` использует `LOAD_USER_EMAIL` и `LOAD_USER_PASSWORD` для получения собственной сессии на каждом VU. После успешного ответа VU использует выданный refresh-токен. `auth-refresh-replay` проверяет ожидаемый HTTP 409 при повторе старого токена после ротации.
- **Ticket Read.** Передайте `TICKET_READ_FIXTURES=ticket_id:department_id,...` с заявками разных отделов и `ACCESS_TOKENS` с тестовыми сессиями, которым доступны эти заявки. Для сосредоточения нагрузки на одном отделе задайте `TICKET_HOT_DEPARTMENT_ID`. Для небольшого smoke можно использовать `TICKET_ID` или `TICKET_IDS`.
- **GPS.** Передайте `GPS_TARGETS=vehicle_id:brigade_id,...` с тестовыми машинами и бригадами. `GPS_HOT_BRIGADE_ID` ограничивает поток одной бригадой. Каждая точка получает уникальный UUID. `GPS_VERIFY_EVERY` задаёт период выборочной проверки истории по ID события, по умолчанию каждая сотая итерация замера. Для записи через runner требуется `-AllowWrites`.
- **Интеграционные чтения через Gateway.** `gateway-read-mix` чередует операции в одном потоке. `gateway-parallel-reads` запускает 15 групп одновременно, поэтому значение из `-Rates` относится к каждой группе. Имена `full` и `services-parallel` доступны для существующих команд.
- **Прямые gRPC-прогоны.** Для Auth, Ticket и Dispatch Preview без Gateway используйте сценарии из [ghz](ghz/README.md) с зависимостями соответствующего сервиса.

```powershell
go run ./load-tests/cmd/capacity run gateway --rate 100
go run ./load-tests/cmd/capacity analyze --k6-stages ./load-tests/results/raw/<run-id>/stages.json
go run ./load-tests/cmd/capacity analyze --k6-stages ./load-tests/results/raw/<run-id>/stages.json --input ./analysis-input.json
go run ./load-tests/cmd/capacity report --input ./load-tests/reports/<run-id>/summary.json
go run ./load-tests/cmd/capacity compare --baseline ./A.json --current ./B.json
go run ./load-tests/cmd/capacity estimate --result ./A.json --measured-server ./measured.yaml --server ./target.yaml --points 3 --efficiency .87
```

Раннер сохраняет `k6.json`, `config.json` и `stages.json` в `results/raw/<run-id>`. Из одного `stages.json` можно построить отчёт по операциям и увидеть, каких данных не хватает для capacity. Чтобы получить вердикт об устойчивости, передайте `--input` с `run_id`, `scenario`, `thresholds` и инфраструктурной частью `stages`. У каждой записи `stages` должны совпадать `name` и `measurement_started_at` из артефакта k6. Снимайте инфраструктурные показатели в течение `measurement_seconds` от этой отметки. Поля утилизации `cpu` и `memory` задаются долями. Для отсутствующего наблюдения оставьте поле пустым или передайте `null`.

Анализатор создаёт `summary.json`, `summary.csv` и `report.md`. N+1 — линейный прогноз по замеру в штатном режиме. Для подтверждения нужна отдельная проверка с потерей реплики.

## Диспетчеризация во время chaos

В `k8s/scripts/run-k6-chaos.ps1` параметры `-DispatchBrigadeId`, `-DispatchDepartmentId` и `-DispatchCategoryId` включают сквозную проверку. Нужна свободная выделенная бригада, подходящая для отдела и категории, и доступный Audit Service, читающий `tickets.events.v1`. Kubernetes-шаблон Audit Service в этой ветке сам не задаёт `KAFKA_BROKERS` и `KAFKA_TOPICS`. Убедитесь, что эти настройки поступают на тестовом стенде.

Пробник создаёт заявку с ключом идемпотентности, назначает бригаду, проверяет итоговое состояние, единственный переход в `ASSIGNED` и событие `ticket.assigned` через Audit API. Затем отменяет свою заявку, освобождая бригаду. `dispatch-probes.json` хранит попытки, заявки с неподтверждённым итогом и дубли. `chaos-events.json` хранит фактические отметки начала воздействия и восстановления Kubernetes. Время восстановления диспетчеризации подтверждается двумя подряд новыми успешными циклами между воздействиями. Допустимое время цикла — максимум из 1 секунды и удвоенного baseline p95. Если наблюдений недостаточно, время восстановления остаётся пустым.

## Конфигурация и Prometheus

- `config/server.example.yaml` — железо, reserved resources, replicas/requests/limits.
- `config/workload.example.yaml` — ступени, mixed workload, user activity, amplification.
- `config/thresholds.example.yaml` — SLO и regression thresholds.
- `config/environments.example.yaml` — Gateway, Prometheus, namespace, production marker.
- `infra/prometheus/queries.yaml` — только метрики, подтверждённые текущими manifests/exporters.

Prometheus client получает `query_range` с context cancellation и сохраняет snapshot, связанный с run interval. Запрос без `confirmed_by` помечается unavailable. Run metadata должен включать git SHA, server/runtime profile, параметры и timestamps. Kubernetes runtime profile получают командой `kubectl get deployments,statefulsets -n <namespace> -o json`; результат сохраняют как `server.json` и сверяют с server profile.

## Интерпретация

Capacity считается по максимальной устойчивой скорости успешных операций в измеренном окне. Для Kafka допустим только поток с `d(lag)/dt <= 0` после stabilization. Business и mixed capacity рассчитываются через подтверждённые amplification factors. Active users — оценка активных, не зарегистрированных пользователей. Экстраполяция разрешена лишь при нескольких resource scaling points (250m/500m/1000m/2000m), стабильном bottleneck и измеренной efficiency; иначе CLI возвращает «insufficient measurements».

## Ограничения и TODO

- Полные Ticket write/cancel/complete, Dispatch reserve/confirm/auto compensation, Routing matrix, SLA scanner, Notification provider, Report/File/MinIO и Kafka producer workloads нельзя корректно завершить одним универсальным fixture без состояния конкретного test deployment. Для них не созданы фиктивные вызовы; ghz каталог объясняет привязку к текущим contracts.
- В текущем коде не подтверждены метрики location history buffer/dropped history, outbox backlog, notification/report queue. Они перечислены как unavailable; для автоматического bottleneck HIGH требуется добавить instrumentation.
- Analytics 1M–500M и SLA 10k–1M требуют отдельного controlled seed в явно выделенные ClickHouse/PostgreSQL test databases. Автоматическое удаление данных отсутствует намеренно.
- SMTP/FCM fake provider и fault injection для 0/10/30% Dispatch failures требуют конфигурируемых test doubles в сервисах; существующие producers/consumers не подменяются выдуманными.
- Фактическая capacity, N+1, soak 2/6/12h, spike recovery и server extrapolation появляются только после прогонов; репозиторий не содержит benchmark numbers.

## Проверка разработки

```powershell
$env:GOCACHE="$PWD/.gocache"
go test ./load-tests/...
go vet ./load-tests/...
k6 inspect ./load-tests/k6/gateway/baseline.js
```

Сценарии `user-load.js`, `business-flow.js`, `real-ip-user.js` и chaos проверяют свои рабочие потоки. Для отчёта capacity используйте профили со `stages.json` и данными Prometheus.
