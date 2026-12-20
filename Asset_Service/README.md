# Сервис объектов инфраструктуры (Asset Service)

## Общее описание и общий принцип работы

`Asset_Service` ведет реестр объектов городской инфраструктуры: карточки и
геометрию, историю состояния, аварии, ремонты, осмотры и планы обслуживания.
PostGIS используется для пространственного поиска. Изменения публикуются через
транзакционную таблицу `outbox_events`.

После аварии, ремонта или осмотра сервис пересчитывает риск отказа. Это
объяснимая балльная формула, а не обученная модель. Итог ограничивается
диапазоном 0–100 и сохраняется вместе с уровнем риска, причинами и рекомендацией.
Чем выше балл, тем раньше стоит осмотреть объект. 90 дней — окно истории
инцидентов, а не срок прогноза. Устаревшее по смыслу поле API
`failure_probability_90d` остаётся для совместимости: это нелинейное
преобразование того же балла, не подтверждённая частота будущих отказов.

Если при сохранении прогноза объект переходит из некритичного уровня риска в
`CRITICAL`, репозиторий публикует событие `asset.RISK_BECAME_CRITICAL`.
Опциональный Kafka worker читает это событие и создает связанную заявку в
Ticket Service с `asset_id`. Новые задания создаются только при
`CRITICAL_RISK_TICKET_ENABLED=true` и настроенных идентификаторах
`CRITICAL_RISK_TICKET_CATEGORY_ID` и `CRITICAL_RISK_TICKET_REQUESTER_ID`.
При отключенной генерации эти идентификаторы продолжают классифицировать историю.

Изменяющие операции принимают `p bool`. Значение `false` возвращает
`ErrForbidden`; значение формируется транспортным слоем из прав пользователя.

## Модели

### Перечисления

| Тип | Значения | Назначение |
|---|---|---|
| `Status` | `PLANNED`, `ACTIVE`, `DAMAGED`, `UNDER_REPAIR`, `NEEDS_REPLACEMENT`, `DECOMMISSIONED` | Состояние объекта. |
| `RiskLevel` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | Уровень рассчитанного риска. |

### `Asset`

| Поле | Тип Go | Назначение |
|---|---|---|
| `ID` | `uuid.UUID` | Идентификатор объекта. |
| `ExternalID` | `*string` | Необязательный идентификатор внешней системы. |
| `DepartmentID` | `uuid.UUID` | Ответственное подразделение. |
| `Type` | `string` | Тип объекта. |
| `Name` | `string` | Название. |
| `Address` | `string` | Адрес. |
| `District` | `string` | Район. |
| `Municipality` | `string` | Муниципальное образование. |
| `Geometry` | `string` | Геометрия в представлении, принятом репозиторием PostGIS. |
| `Model` | `string` | Модель оборудования. |
| `SerialNumber` | `string` | Серийный номер. |
| `Owner` | `string` | Владелец. |
| `ServiceOrganization` | `string` | Обслуживающая организация. |
| `Contractor` | `string` | Подрядчик. |
| `Status` | `Status` | Текущее состояние. |
| `InstallationYear` | `*int32` | Год установки. |
| `ServiceLifeYears` | `*int32` | Нормативный срок службы в годах. |
| `WarrantyUntil` | `*time.Time` | Окончание гарантии. |
| `InspectionIntervalDays` | `int32` | Интервал осмотра в днях. |
| `ResponseNormMinutes` | `int32` | Норматив реакции в минутах. |
| `RepairNormMinutes` | `int32` | Норматив ремонта в минутах. |
| `Criticality` | `float64` | Критичность от 0 до 1. |
| `RiskScore` | `float64` | Последняя оценка риска от 0 до 100. |
| `RiskLevel` | `RiskLevel` | Последний уровень риска. |
| `LastRepairAt` | `*time.Time` | Время последнего ремонта. |
| `NextInspectionAt` | `*time.Time` | Плановая дата следующего осмотра. |
| `CreatedAt`, `UpdatedAt` | `time.Time` | Время создания и изменения. |

### Остальные структуры

| Структура | Поля и назначение |
|---|---|
| `CreateInput` | Встраивает все поля `Asset`; `ActorID` — автор создания. |
| `UpdateInput` | `ID` — объект; необязательные `Name`, `Address`, `Geometry`, `Contractor`, `Criticality` задают только изменяемые значения. |
| `Filter` | `DepartmentID` — подразделение; `Type` — тип; `District` — район; `Status` — состояние; `RiskLevel` — риск; `Limit`, `Offset` — страница. |
| `Prediction` | `AssetID` — объект; `Score` — балл; `Probability` — производный индекс для совместимости, не вероятность; `Level` — уровень; `Factors` — объясняющие причины; `Action` — рекомендация; `CalculatedAt` — время расчета. |
| `Incident` | `ID` — авария; `AssetID` — объект; `TicketID` — необязательная заявка; `FailureType` — вид отказа; `Description` — описание; `Source` — источник; `Priority` — приоритет; `Repeated` — повторность; `OccurredAt` — время. |
| `Repair` | `ID` — ремонт; `AssetID` — объект; `IncidentID`, `TicketID`, `BrigadeID` — необязательные связи; `Description` — работы; `ReplacedComponents` — замененные части; `DurationMinutes` — длительность; `CompletedAt` — завершение. |
| `Inspection` | `ID` — осмотр; `AssetID` — объект; `InspectorID` — проверяющий; `Kind` — вид; `Result` — результат; `Recommendation` — рекомендация; `DefectFound` — найден дефект; `ConditionScore` — состояние от 0 до 1; `InspectedAt` — время. |
| `Plan` | `ID` — план; `AssetID` — объект; `Kind` — вид обслуживания; `IntervalDays` — период; `NextDueAt` — следующий срок; `Active` — активность; `LastCompletedAt` — последнее выполнение. |

## Функции

Имя функции открывает её реализацию в ветке `test`; структуры параметров и результатов описаны в конце README.

### func [NewService](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/service.go#L29)

```go
func NewService(r repository.AssetRepository, l *zap.Logger) *Service
```

Типы: [AssetRepository](#type-assetrepository), [Service](#type-service).

Структуры: [AssetRepository](#type-assetrepository).

Создает оболочку `Service` и реализацию с репозиторием и журналом.

### func (*AssetServiceStruct) [Create](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L19)

```go
func (s *AssetServiceStruct) Create(c context.Context, v models.CreateInput, p bool) (*models.Asset, error)
```

Типы: [Asset](#type-asset), [AssetServiceStruct](#type-assetservicestruct), [CreateInput](#type-createinput).

Структуры: [CreateInput](#type-createinput), [Asset](#type-asset).

Требует право изменения, ненулевое подразделение, название, тип и геометрию.
Критичность должна быть от 0 до 1. После проверки вызывает репозиторий и
записывает созданный идентификатор и тип в журнал.

### func (*AssetServiceStruct) [Get](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L38)

```go
func (s *AssetServiceStruct) Get(c context.Context, id uuid.UUID) (*models.Asset, error)
```

Типы: [Asset](#type-asset), [AssetServiceStruct](#type-assetservicestruct).

Структуры: [Asset](#type-asset).

Возвращает объект по UUID напрямую из репозитория.

### func (*AssetServiceStruct) [Update](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L41)

```go
func (s *AssetServiceStruct) Update(c context.Context, v models.UpdateInput, p bool) (*models.Asset, error)
```

Типы: [Asset](#type-asset), [AssetServiceStruct](#type-assetservicestruct), [UpdateInput](#type-updateinput).

Структуры: [UpdateInput](#type-updateinput), [Asset](#type-asset).

Требует право изменения. Если критичность передана, проверяет диапазон 0–1,
после чего выполняет частичное обновление и журналирует успех.

### func (*AssetServiceStruct) [List](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L54)

```go
func (s *AssetServiceStruct) List(c context.Context, f models.Filter) ([]*models.Asset, int64, error)
```

Типы: [Asset](#type-asset), [AssetServiceStruct](#type-assetservicestruct), [Filter](#type-filter).

Структуры: [Filter](#type-filter), [Asset](#type-asset).

Нормализует `Limit`: неположительное значение заменяет на 20, значение больше
100 — на 100. Передает фильтр и смещение репозиторию.

### func (*AssetServiceStruct) [ChangeStatus](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L63)

```go
func (s *AssetServiceStruct) ChangeStatus(c context.Context, id uuid.UUID, st models.Status, a uuid.UUID, reason string, p bool) (*models.Asset, error)
```

Типы: [Asset](#type-asset), [AssetServiceStruct](#type-assetservicestruct).

Структуры: [Asset](#type-asset).

Требует право изменения и передает объект, новое состояние, автора и причину
репозиторию. Репозиторий изменяет карточку и пишет историю состояния.

### func (*AssetServiceStruct) [Nearby](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L69)

```go
func (s *AssetServiceStruct) Nearby(c context.Context, lat, lon, r float64, t *string, l int32) ([]*models.Asset, error)
```

Типы: [Asset](#type-asset), [AssetServiceStruct](#type-assetservicestruct).

Структуры: [Asset](#type-asset).

Проверяет широту от -90 до 90, долготу от -180 до 180 и положительный радиус.
Предел вне диапазона 1–100 заменяет на 20. Передает координаты, радиус,
необязательный тип и предел пространственному запросу репозитория.

### func (*AssetServiceStruct) [Incident](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L78)

```go
func (s *AssetServiceStruct) Incident(c context.Context, v models.Incident, p bool) (*models.Incident, *models.Prediction, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Incident](#type-incident), [Prediction](#type-prediction).

Структуры: [Incident](#type-incident), [Prediction](#type-prediction).

Требует право изменения, записывает аварию через `RecordIncident`, затем
немедленно вызывает `calculate` для объекта. Возвращает и аварию, и новый
прогноз; ошибка расчета возникает уже после успешной записи аварии.

### func (*AssetServiceStruct) [Repair](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L89)

```go
func (s *AssetServiceStruct) Repair(c context.Context, v models.Repair, p bool) (*models.Repair, *models.Prediction, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Prediction](#type-prediction), [Repair](#type-repair).

Структуры: [Repair](#type-repair), [Prediction](#type-prediction).

Требует право, завершает ремонт и затем пересчитывает риск. Как и для аварии,
ошибка расчета не отменяет уже сохраненный ремонт.

### func (*AssetServiceStruct) [Inspection](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L100)

```go
func (s *AssetServiceStruct) Inspection(c context.Context, v models.Inspection, p bool) (*models.Inspection, *models.Prediction, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Inspection](#type-inspection), [Prediction](#type-prediction).

Структуры: [Inspection](#type-inspection), [Prediction](#type-prediction).

Требует право и оценку состояния от 0 до 1. Записывает осмотр и пересчитывает
риск объекта.

### func (*AssetServiceStruct) [CreatePlan](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L114)

```go
func (s *AssetServiceStruct) CreatePlan(c context.Context, v models.Plan, p bool) (*models.Plan, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Plan](#type-plan).

Структуры: [Plan](#type-plan).

Требует право и положительный `IntervalDays`, затем создает план через
репозиторий.

### func (*AssetServiceStruct) [Due](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L123)

```go
func (s *AssetServiceStruct) Due(c context.Context, d *uuid.UUID, t time.Time, l, o int32) ([]*models.Plan, int64, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Plan](#type-plan).

Структуры: [Plan](#type-plan).

Заменяет неположительный предел на 20. Возвращает планы, срок которых наступил
к моменту `t`, с необязательным ограничением по подразделению и смещением.
Верхняя граница предела в прикладном слое не задается.

### func (*AssetServiceStruct) [Prediction](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L129)

```go
func (s *AssetServiceStruct) Prediction(c context.Context, id uuid.UUID) (*models.Prediction, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Prediction](#type-prediction).

Структуры: [Prediction](#type-prediction).

Пытается прочитать последний прогноз. Только если репозиторий сообщает «не
найдено», рассчитывает и сохраняет новый прогноз на текущее время UTC.
Остальные ошибки возвращает без пересчета.

### func (*AssetServiceStruct) [Recalculate](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L136)

```go
func (s *AssetServiceStruct) Recalculate(c context.Context, d *uuid.UUID, p bool) (int64, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct).

Требует право, получает идентификаторы объектов выбранного подразделения или
всех объектов и последовательно вызывает `calculate`. При первой ошибке
останавливается и возвращает число уже пересчитанных объектов.

### func (*AssetServiceStruct) [calculate](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L153)

```go
func (s *AssetServiceStruct) calculate(c context.Context, id uuid.UUID, now time.Time) (*models.Prediction, error)
```

Типы: [AssetServiceStruct](#type-assetservicestruct), [Prediction](#type-prediction).

Структуры: [Prediction](#type-prediction).

1. Загружает факты риска на момент `now`.
2. Начинает с `Criticality * 20`.
3. При известном положительном сроке службы добавляет не более 25 баллов:
   `age / serviceLife * 25`. При доле не меньше 0,8 добавляет причину об
   исчерпании срока.
4. За инциденты последних 90 дней добавляет не более 25 баллов:
   `Incidents90 * 7 + Repeat90 * 5`. Повторы добавляют отдельную причину.
5. За просрочку осмотра добавляет не более 15 баллов:
   `DaysInspectionOverdue / 10`.
6. При известной последней оценке состояния добавляет
   `(1 - LastCondition) * 15`; значение ниже 0,5 отмечается как плохое.
7. Ограничивает сумму 100 и округляет до одной десятой.
8. Назначает уровень: `MEDIUM` от 35, `HIGH` от 60, `CRITICAL` от 75,
   иначе `LOW`; одновременно выбирает текст рекомендации.
9. Вычисляет производный индекс для существующего поля `failure_probability_90d`:
   `round((1 - exp(-score / 55)) * 1000) / 10`.
10. Сохраняет прогноз и возвращает его.

При переходе сохраненного уровня риска в `CRITICAL` репозиторий дополнительно
формирует payload для `asset.RISK_BECAME_CRITICAL`: объект, подразделение,
адрес, координаты точки внутри геометрии и сам прогноз. Проверка старого уровня
выполняется под `FOR UPDATE`, поэтому повторный пересчет уже критичного объекта
не публикует новое событие для создания заявки.

### func (*AssetServiceStruct) [logger](https://github.com/FIZZI-77/automatic_system/blob/test/Asset_Service/src/core/service/asset_service.go#L211)

```go
func (s *AssetServiceStruct) logger() *zap.Logger
```

Типы: [AssetServiceStruct](#type-assetservicestruct).

Возвращает настроенный `zap.Logger`, а при его отсутствии — `zap.NewNop()`.

### type `criticalticket.Worker`

Читает `assets.events.v1` в группе `asset-critical-ticket-v1` и обрабатывает
только `asset.RISK_BECAME_CRITICAL`. Для события вызывает
`TicketService.CreateTicket` с системным requester, категорией из конфигурации,
приоритетом `HIGH`, адресом и координатами объекта, а также `asset_id`.

Повторная доставка Kafka-сообщения защищена metadata
`x-idempotency-key=asset-critical-risk:<event_id>`; offset коммитится только
после успешного ответа Ticket Service. Включение worker настраивается
отдельно от пары идентификаторов для классификации истории.


## Структура БД

### `assets` — карточки объектов

| Поле | Тип PostgreSQL | Назначение |
|---|---|---|
| `id` | `uuid` | Первичный ключ. |
| `external_id` | `text` | Уникальный внешний идентификатор. |
| `department_id` | `uuid` | Ответственное подразделение. |
| `type`, `name` | `text` | Тип и название. |
| `address`, `district`, `municipality` | `text` | Адрес, район и муниципалитет. |
| `geometry` | `geometry(Geometry,4326)` | Геометрия PostGIS в WGS 84. |
| `status` | `text` | Состояние, по умолчанию `ACTIVE`. |
| `model`, `serial_number` | `text` | Модель и серийный номер. |
| `installation_year`, `service_life_years` | `int` | Год установки и срок службы. |
| `warranty_until` | `timestamptz` | Окончание гарантии. |
| `owner`, `service_organization`, `contractor` | `text` | Владелец, обслуживающая организация и подрядчик. |
| `inspection_interval_days` | `int` | Интервал осмотра, по умолчанию 365. |
| `response_norm_minutes` | `int` | Норматив реакции, по умолчанию 60. |
| `repair_norm_minutes` | `int` | Норматив ремонта, по умолчанию 1440. |
| `criticality` | `double precision` | Критичность, по умолчанию 0,5. |
| `risk_score` | `double precision` | Последний балл риска. |
| `risk_level` | `text` | Последний уровень риска. |
| `last_repair_at`, `next_inspection_at` | `timestamptz` | Последний ремонт и следующий осмотр. |
| `created_at`, `updated_at` | `timestamptz` | Времена записи. |

Пространственный индекс создан по `geometry`, составной индекс — по
`department_id`, `type`, `status`, `risk_level`.

### `asset_status_history` — история состояний

| Поле | Тип | Назначение |
|---|---|---|
| `id` | `uuid` | Первичный ключ. |
| `asset_id` | `uuid` | Объект, внешний ключ на `assets`. |
| `old_status`, `new_status` | `text` | Предыдущее и новое состояния. |
| `reason` | `text` | Причина изменения. |
| `changed_by` | `uuid` | Автор изменения. |
| `created_at` | `timestamptz` | Время изменения. |

### `asset_incidents` — аварии

| Поле | Тип | Назначение |
|---|---|---|
| `id`, `asset_id` | `uuid` | Авария и объект. |
| `ticket_id` | `uuid` | Связанная заявка. |
| `failure_type`, `description`, `source`, `priority` | `text` | Вид отказа, описание, источник и приоритет. |
| `repeated` | `bool` | Повторный случай. |
| `occurred_at` | `timestamptz` | Время аварии. |

### `asset_repairs` — ремонты

| Поле | Тип | Назначение |
|---|---|---|
| `id`, `asset_id` | `uuid` | Ремонт и объект. |
| `incident_id`, `ticket_id`, `brigade_id` | `uuid` | Необязательные связи с аварией, заявкой и бригадой. |
| `description`, `replaced_components` | `text` | Работы и замененные части. |
| `duration_minutes` | `int` | Длительность. |
| `completed_at` | `timestamptz` | Завершение. |

### `asset_inspections` — осмотры

| Поле | Тип | Назначение |
|---|---|---|
| `id`, `asset_id`, `inspector_user_id` | `uuid` | Осмотр, объект и проверяющий. |
| `kind`, `result`, `recommendation` | `text` | Вид, результат и рекомендация. |
| `defect_found` | `bool` | Обнаружен дефект. |
| `condition_score` | `double precision` | Оценка состояния. |
| `inspected_at` | `timestamptz` | Время осмотра. |

### `maintenance_plans` — планы обслуживания

| Поле | Тип | Назначение |
|---|---|---|
| `id`, `asset_id` | `uuid` | План и объект. |
| `kind` | `text` | Вид обслуживания. |
| `interval_days` | `int` | Период в днях. |
| `next_due_at` | `timestamptz` | Следующий срок. |
| `active` | `bool` | Активность. |
| `last_completed_at` | `timestamptz` | Последнее выполнение. |

Пара `(asset_id, kind)` уникальна.

### `failure_predictions` — оценки риска

| Поле | Тип | Назначение |
|---|---|---|
| `id`, `asset_id` | `uuid` | Прогноз и объект. |
| `risk_score` | `double precision` | Балл риска. |
| `risk_level` | `text` | Уровень. |
| `failure_probability_90d` | `double precision` | Производный индекс для совместимости; не вероятность отказа за 90 дней. |
| `factors` | `jsonb` | Объясняющие причины. |
| `recommended_action` | `text` | Рекомендуемое действие. |
| `calculated_at` | `timestamptz` | Время расчета. |

### `outbox_events` — исходящие события

| Поле | Тип | Назначение |
|---|---|---|
| `id`, `aggregate_id` | `uuid` | Событие и объект. |
| `event_type` | `text` | Вид события. |
| `payload` | `jsonb` | Содержимое. |
| `status` | `text` | Состояние публикации. |
| `attempts` | `int` | Число попыток. |
| `next_attempt_at`, `locked_at`, `sent_at`, `created_at` | `timestamptz` | Планирование, захват, отправка и создание. |
| `last_error` | `text` | Последняя ошибка. |

## Структуры параметров и результатов

### type Asset

```go
type Asset struct {
	ID                     uuid.UUID
	ExternalID             *string
	DepartmentID           uuid.UUID
	Type                   string
	Name                   string
	Address                string
	District               string
	Municipality           string
	Geometry               string
	Model                  string
	SerialNumber           string
	Owner                  string
	ServiceOrganization    string
	Contractor             string
	Status                 Status
	InstallationYear       *int32
	ServiceLifeYears       *int32
	WarrantyUntil          *time.Time
	InspectionIntervalDays int32
	ResponseNormMinutes    int32
	RepairNormMinutes      int32
	Criticality            float64
	RiskScore              float64
	RiskLevel              RiskLevel
	LastRepairAt           *time.Time
	NextInspectionAt       *time.Time
	CreatedAt              time.Time
	UpdatedAt              time.Time
}
```

### type AssetRepository

```go
type AssetRepository interface {
	Create(context.Context, models.CreateInput) (*models.Asset, error)
	Update(context.Context, models.UpdateInput) (*models.Asset, error)
	Get(context.Context, uuid.UUID) (*models.Asset, error)
	List(context.Context, models.Filter) ([]*models.Asset, int64, error)
	ChangeStatus(context.Context, uuid.UUID, models.Status, uuid.UUID, string) (*models.Asset, error)
	Nearby(context.Context, float64, float64, float64, *string, int32) ([]*models.Asset, error)
	RecordIncident(context.Context, models.Incident) (*models.Incident, error)
	CompleteRepair(context.Context, models.Repair) (*models.Repair, error)
	RecordInspection(context.Context, models.Inspection) (*models.Inspection, error)
	CreatePlan(context.Context, models.Plan) (*models.Plan, error)
	DuePlans(context.Context, *uuid.UUID, time.Time, int32, int32) ([]*models.Plan, int64, error)
	RiskFacts(context.Context, uuid.UUID, time.Time) (RiskFacts, error)
	SavePrediction(context.Context, models.Prediction) error
	GetPrediction(context.Context, uuid.UUID) (*models.Prediction, error)
	ListIDs(context.Context, *uuid.UUID) ([]uuid.UUID, error)
}
```

### type AssetServiceStruct

```go
type AssetServiceStruct struct {
	repo repository.AssetRepository
	log  *zap.Logger
}
```

### type CreateInput

```go
type CreateInput struct {
	Asset
	ActorID uuid.UUID
}
```

### type Filter

```go
type Filter struct {
	DepartmentID *uuid.UUID
	Type         *string
	District     *string
	Status       *Status
	RiskLevel    *RiskLevel
	Limit        int32
	Offset       int32
}
```

### type Incident

```go
type Incident struct {
	ID          uuid.UUID
	AssetID     uuid.UUID
	TicketID    *uuid.UUID
	FailureType string
	Description string
	Source      string
	Priority    string
	Repeated    bool
	OccurredAt  time.Time
}
```

### type Inspection

```go
type Inspection struct {
	ID             uuid.UUID
	AssetID        uuid.UUID
	InspectorID    uuid.UUID
	Kind           string
	Result         string
	Recommendation string
	DefectFound    bool
	ConditionScore float64
	InspectedAt    time.Time
}
```

### type Plan

```go
type Plan struct {
	ID              uuid.UUID
	AssetID         uuid.UUID
	Kind            string
	IntervalDays    int32
	NextDueAt       time.Time
	Active          bool
	LastCompletedAt *time.Time
}
```

### type Prediction

```go
type Prediction struct {
	AssetID      uuid.UUID
	Score        float64
	Probability  float64
	Level        RiskLevel
	Factors      []string
	Action       string
	CalculatedAt time.Time
}
```

### type Repair

```go
type Repair struct {
	ID                 uuid.UUID
	AssetID            uuid.UUID
	IncidentID         *uuid.UUID
	TicketID           *uuid.UUID
	BrigadeID          *uuid.UUID
	Description        string
	ReplacedComponents string
	DurationMinutes    int32
	CompletedAt        time.Time
}
```

### type Service

```go
type Service struct{ AssetService }
```

### type UpdateInput

```go
type UpdateInput struct {
	ID          uuid.UUID
	Name        *string
	Address     *string
	Geometry    *string
	Contractor  *string
	Criticality *float64
}
```

### type prediction

```go
type prediction struct {
	Score       float64  `json:"Score"`
	Probability float64  `json:"Probability"`
	Level       string   `json:"Level"`
	Factors     []string `json:"Factors"`
	Action      string   `json:"Action"`
}
```


### Что считается фактом по объекту

- Задание на профилактический осмотр **не является поломкой**: потребитель Ticket не добавляет инцидент, только если совпали и `CRITICAL_RISK_TICKET_CATEGORY_ID`, и `CRITICAL_RISK_TICKET_REQUESTER_ID`. Эта пара должна быть выделена для профилактики и сохраняться при replay. События без неё остаются обычными заявками. Изменение не удаляет уже записанную историю.
- Ремонт, внесённый задним числом, сохраняется в журнале. Он не уменьшает `last_repair_at`, не восстанавливает списанный объект и не снимает более новый дефект. Аналогично, импорт старого дефекта не отменяет более поздний ремонт.
- `RecordInspection` без плана — обычный осмотр. Чтобы исполнить активный план, передайте `plan_id` и стабильный `inspected_at`: объект и вид работ должны совпасть. Gateway передаёт UUID как gRPC metadata `x-asset-maintenance-plan-id`. Осмотр, отметка плана, следующий срок и outbox фиксируются в одной транзакции. Для повтора пришлите те же время и данные: новой записи не будет. Другая дата означает другой осмотр.
- Специализированная ручка риска возвращает расчёт по текущей версии фактов, не старше часа. Новые факты инвалидируют кэш; параллельная запись устаревшего расчёта отклоняется (`Aborted`). Оценки в перечне объектов — последние сохранённые снимки, не массовый пересчёт на момент просмотра. Балл определяет приоритет обследования, не вероятность аварии.
- Потребитель критического риска повторяет **то же сообщение** до успеха. Для неустранимой ошибки (например, неверной конфигурации или повреждённого сообщения) эта копия потребителя не движется дальше. Автоматического карантина нет: исправьте причину и повторите обработку; следите за лагом и записью partition/offset в журнале.
