# Сервис отчётов (Report Service)

## Правила работы с актами

PDF сначала загружается и подтверждается без привязки. File связывает этот документ и до 20 исходных файлов в одной транзакции. Если загрузка PDF или проверка хотя бы одного исходного файла завершается ошибкой, не возникает частичной привязки; повтор для того же акта допустим.

Для обоих исходов формирования акта (`ticket.completion_report.generated.v1` и `.failed.v1`) передаются `work_report_id`, `ticket_id`, `requested_by`. Только успех содержит `file_id`. Если Kafka не подтвердила публикацию результата, Report отправляет тот же результат с тем же `event_id`. Если результат уже опубликован, а координатор группы сменился до подтверждения входного сообщения, Report повторяет **только commit его offset**. Следующее сообщение в это время не читается, PDF повторно не создаётся. На одну попытку commit отводится 10 секунд, пауза увеличивается с 250 миллисекунд до 5 секунд. При штатном завершении ожидание прерывается. При окончательной ошибке обязательного consumer gRPC health возвращает `NOT_SERVING`: под не остаётся готовым с остановленной обработкой актов.

После перезапуска возможна повторная доставка неподтверждённой команды: создание файла и commit в Kafka не являются одной транзакцией. Итоговый акт выбирает Ticket; для лишнего файла используется компенсация.

В акте может быть до 20 разных вложений. Для всех фотографий **вместе** допускается 25 МиБ исходных данных и 24 млн пикселей; каждая сторона снимка не длиннее 12 000 пикселей. JPEG встраивается без перекодирования, PNG, GIF и WebP размещаются на белом фоне страницы. Исходные файлы не изменяются; PDF, CSV и XLSX остаются самостоятельными вложениями. Готовый акт не должен превышать 24 МиБ при лимите File в 25 МиБ. Если фото повреждено или превышен бюджет, весь акт отклоняется с причиной: пустой или неполный документ не загружается. HTTP и Kafka используют один слот формирования на экземпляр Report, чтобы несколько актов не заняли память одновременно. В акте указывается **состав бригады на дату оформления**, а не подтверждённые участники смены. Аналитическая разбивка показывает до 100 ведомств; строка `Other / unspecified` содержит остаток до общего числа заявок, включая записи без ведомства.


### Порядок обновления

При согласованном обновлении дождитесь завершения активных задач старого Report и остановите его обработчик на время переключения. Примените миграцию шаблонов Notification и обновите Notification. Затем обновите File и только после этого включите новый Report. Старый File отклоняет внутренний тип `work_report_bundle` без привязки, а старому Report недоступна новая ограниченная компенсация, поэтому не оставляйте их в смешанном режиме. Проверьте два исхода на тестовой заявке: уведомление инициатору о сгенерированном документе и уведомление об ошибке для повреждённого фото.

Автоматической сверки файлов после аварийного завершения процесса между загрузкой и публикацией здесь нет. Не удаляйте подтверждённые или связанные файлы по одному возрасту: сверяйте акт и результат с Ticket.

## Общее описание и общий принцип работы

`Report_Service` ставит в очередь и формирует документы PDF, XLSX и CSV по
данным `Analytics_Service`. PostgreSQL хранит состояние задания и исходящие
события. Готовый документ передается `File_Service`, который сохраняет его в
S3 и возвращает `file_id`.

Обычный путь задания:
`PENDING -> PROCESSING -> COMPLETED`. Ошибка дает `FAILED`, отмена —
`CANCELED`. Обработчик `ProcessNext` захватывает одну ожидающую запись через
репозиторий; запрос базы использует `FOR UPDATE SKIP LOCKED`, поэтому несколько
экземпляров могут разбирать очередь без двойного захвата.

### Очередь аналитических отчетов

```mermaid
flowchart LR
    A["Задание PENDING в PostgreSQL"] --> B["Захват ProcessNext"]
    B --> C["Получение данных из Analytics"]
    C --> D["Создание PDF, XLSX или CSV"]
    D --> E["Загрузка через File"]
    E --> F["Состояние COMPLETED и file_id"]
    C -->|ошибка| X["Состояние FAILED"]
    D -->|ошибка| X
    E -->|ошибка| X
```

Это очередь аналитических документов. Итоговый отчет о выполненных работах
обрабатывается отдельно из события заявки; его путь показан в
[Ticket Service](../Ticket_Service/README.md#формирование-итогового-отчета).
Этапы очереди реализованы в
[`ProcessNext`](src/core/service/report_service.go).

## Модели

### Перечисления

| Тип | Значения | Назначение |
|---|---|---|
| `Type` | `TICKET_OVERVIEW`, `SLA_SUMMARY`, `TICKET_BREAKDOWN`, `DAILY_TICKETS` | Состав данных документа. |
| `Format` | `PDF`, `XLSX`, `CSV` | Формат готового файла. |
| `Status` | `PENDING`, `PROCESSING`, `COMPLETED`, `FAILED`, `CANCELED` | Состояние задания. |

### Основные структуры

| Структура | Поля и назначение |
|---|---|
| `Filter` | `From`, `To` — границы периода; `DepartmentID` — подразделение; `CategoryID` — категория; `Priority` — приоритет. Все поля необязательны. |
| `Report` | `ID` — задание; `RequestedBy` — заказавший пользователь; `Name` — имя документа; `Type` — состав; `Format` — формат; `Status` — состояние; `Filter` — отбор аналитики; `ActorRoles` — роли заказчика, сохраненные на момент создания; `FileID` — готовый файл; `Error` — ошибка; `Attempts` — попытки; `CreatedAt`, `UpdatedAt` — времена; `CompletedAt` — завершение. |
| `CreateInput` | `RequestedBy` — заказчик; `Name` — имя; `Type` — вид отчета; `Format` — формат; `Filter` — отбор; `ActorRoles` — роли для чтения исходных данных и файла. |
| `ListFilter` | `RequestedBy` — необязательный заказчик; `Status` — состояние; `Limit` — размер страницы; `Offset` — смещение. |
| `Artifact` | `Name` — имя файла; `ContentType` — тип содержимого; `Data` — готовые байты. |
| `Download` | `Report` — задание; `URL` — временная ссылка; `ExpiresAt` — срок ссылки. |

### Снимок акта выполненных работ

| Структура | Поля и назначение |
|---|---|
| `CompletionReport` | `WorkReportID` — отчет о работах; `RequestedBy` — заказчик; `ActorRoles` — его роли; `Ticket` — снимок заявки; `Brigade` — снимок бригады; `OpenedBy` — имя автора заявки; `Description` — описание работ; `FileIDs` — вложения. Имена разрешаются шлюзом заранее, поэтому документ не меняется после изменения профилей. |
| `CompletionTicket` | `ID` — заявка; `Title` — заголовок; `Address` — адрес. |
| `CompletionBrigade` | `ID` — бригада; `Name` — название; `Members` — участники. |
| `CompletionBrigadeMember` | `UserID` — пользователь; `FullName` — сохраненное полное имя; `Role` — роль в бригаде. |
| `EmbeddedImage` | `Name` — имя; `ContentType` — тип; `Data` — байты встроенного изображения. |
| `CompletionReportResult` | `FileID` — созданный файл; `Name` — имя файла. |
| `CompletionCompensation` | `WorkReportID` — отчет о работах; `FileID` — удаляемый при компенсации файл; `RequestedBy` — пользователь; `ActorRoles` — роли для обращения к файловому сервису. |

### `CreateInput.Validate`

Требует ненулевого `RequestedBy`, имя длиной от 3 до 160 байтов, одно из
поддерживаемых значений `Type` и `Format`. Если обе границы периода заданы,
`From` не может быть позже `To`.

## Функции

Имя функции открывает её реализацию в ветке `test`; структуры параметров и результатов описаны в конце README.

### func (*ReportServiceStruct) [Create](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L23)

```go
func (s *ReportServiceStruct) Create(c context.Context, v models.CreateInput) (*models.Report, error)
```

Типы: [CreateInput](#type-createinput), [Report](#type-report), [ReportServiceStruct](#type-reportservicestruct).

Структуры: [CreateInput](#type-createinput), [Report](#type-report).

Проверяет `CreateInput`, создает через репозиторий задание `PENDING` и при
успехе записывает идентификатор, вид и формат в журнал. Возвращает созданный
`Report`.

### func (*ReportServiceStruct) [Get](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L33)

```go
func (s *ReportServiceStruct) Get(c context.Context, id, actor uuid.UUID, privileged bool) (*models.Report, error)
```

Типы: [Report](#type-report), [ReportServiceStruct](#type-reportservicestruct).

Структуры: [Report](#type-report).

Загружает отчет. Если вызывающий не является владельцем и не имеет
привилегированного признака, возвращает `ErrForbidden`. Ошибка репозитория
возвращается без преобразования.

### func (*ReportServiceStruct) [List](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L40)

```go
func (s *ReportServiceStruct) List(c context.Context, actor uuid.UUID, privileged bool, status *models.Status, limit, offset int32) ([]*models.Report, int64, error)
```

Типы: [Report](#type-report), [ReportServiceStruct](#type-reportservicestruct).

Структуры: [Report](#type-report).

Нормализует размер страницы: значение не больше нуля заменяет на 20, больше
100 — на 100. Для непривилегированного пользователя добавляет ограничение по
`RequestedBy`; привилегированный пользователь может видеть все задания.
Возвращает страницу, общий счетчик и ошибку.

### func (*ReportServiceStruct) [Cancel](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L53)

```go
func (s *ReportServiceStruct) Cancel(c context.Context, id, actor uuid.UUID, p bool) (*models.Report, error)
```

Типы: [Report](#type-report), [ReportServiceStruct](#type-reportservicestruct).

Структуры: [Report](#type-report).

Сначала вызывает `Get`, тем самым проверяя существование и права. Затем
репозиторий отменяет только допустимое состояние. Если условное обновление не
нашло строку, метод возвращает `ErrInvalidState`.

### func (*ReportServiceStruct) [Retry](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L63)

```go
func (s *ReportServiceStruct) Retry(c context.Context, id, actor uuid.UUID, p bool) (*models.Report, error)
```

Типы: [Report](#type-report), [ReportServiceStruct](#type-reportservicestruct).

Структуры: [Report](#type-report).

Проверяет доступ через `Get`, после чего просит репозиторий вернуть допустимое
ошибочное задание в очередь. Отсутствие строки для условного перехода
преобразуется в `ErrInvalidState`.

### func (*ReportServiceStruct) [Download](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L73)

```go
func (s *ReportServiceStruct) Download(c context.Context, id, actor uuid.UUID, roles []string, p bool) (models.Download, error)
```

Типы: [Download](#type-download), [ReportServiceStruct](#type-reportservicestruct).

Структуры: [Download](#type-download).

Проверяет права через `Get`, требует `StatusCompleted` и непустой `FileID`.
Передает идентификаторы файла и пользователя вместе с ролями в
`FileStorage.Download`. Возвращает отчет, ссылку и срок ее действия.

### func (*ReportServiceStruct) [ProcessNext](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L84)

```go
func (s *ReportServiceStruct) ProcessNext(c context.Context) (bool, error)
```

Типы: [ReportServiceStruct](#type-reportservicestruct).

1. Вызывает `repo.Claim`. Отсутствие ожидающего задания возвращает
   `(false, nil)`.
2. Получает строки отчета через `AnalyticsSource.Build`.
3. Передает строки, имя и формат в `Generator.Generate`.
4. Загружает полученный `Artifact` через `FileStorage.Upload`.
5. Помечает задание завершенным и сохраняет `file_id`.
6. При ошибке любого этапа пытается записать `FAILED` и текст ошибки. Ошибка
   этой дополнительной записи журналируется отдельно.
7. Возвращает `true`, если задание было захвачено, даже когда обработка
   завершилась ошибкой.

### func (*ReportServiceStruct) [log](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/report_service.go#L115)

```go
func (s *ReportServiceStruct) log() *zap.Logger
```

Типы: [ReportServiceStruct](#type-reportservicestruct).

Возвращает настроенный журнал. Если он отсутствует, возвращает
`zap.NewNop()`, поэтому вызовы журналирования безопасны.

### func [NewService](https://github.com/FIZZI-77/automatic_system/blob/test/Report_Service/src/core/service/service.go#L39)

```go
func NewService(repo repository.ReportRepository, source AnalyticsSource, files FileStorage, generator Generator, logger *zap.Logger) *Service
```

Типы: [AnalyticsSource](#type-analyticssource), [FileStorage](#type-filestorage), [Generator](#type-generator), [ReportRepository](#type-reportrepository), [Service](#type-service).

Структуры: [ReportRepository](#type-reportrepository), [AnalyticsSource](#type-analyticssource), [FileStorage](#type-filestorage), [Generator](#type-generator).

Принимает репозиторий, источник аналитики, файловое хранилище, генератор и
журнал. Создает одну `ReportServiceStruct` и встраивает ее одновременно как
`ReportService` и `JobProcessor`.

## Структура БД

### `reports` — задания на формирование

| Поле | Тип PostgreSQL | Назначение и ограничения |
|---|---|---|
| `id` | `UUID` | Первичный ключ. |
| `requested_by` | `UUID` | Заказчик; обязателен. |
| `actor_roles` | `TEXT[]` | Снимок ролей; по умолчанию пустой массив. |
| `name` | `VARCHAR(160)` | Имя документа. |
| `type` | `VARCHAR(32)` | Один из четырех видов отчета. |
| `format` | `VARCHAR(8)` | `PDF`, `XLSX` или `CSV`. |
| `status` | `VARCHAR(16)` | Одно из пяти состояний; по умолчанию `PENDING`. |
| `filter` | `JSONB` | Условия аналитики; по умолчанию пустой объект. |
| `file_id` | `UUID` | Идентификатор готового файла. |
| `error` | `TEXT` | Текст последней ошибки. |
| `attempts` | `INTEGER` | Число попыток, по умолчанию 0. |
| `created_at` | `TIMESTAMPTZ` | Время создания. |
| `updated_at` | `TIMESTAMPTZ` | Время изменения. |
| `completed_at` | `TIMESTAMPTZ` | Время завершения. |

Индексы поддерживают историю пользователя и захват ожидающих заданий.

### `outbox_events` — исходящие события

| Поле | Тип PostgreSQL | Назначение и ограничения |
|---|---|---|
| `id` | `UUID` | Первичный ключ. |
| `aggregate_id` | `UUID` | Идентификатор отчета. |
| `event_type` | `TEXT` | Вид события. |
| `payload` | `JSONB` | Содержимое события. |
| `status` | `TEXT` | Состояние публикации, по умолчанию `PENDING`. |
| `attempts` | `INTEGER` | Число попыток. |
| `next_attempt_at` | `TIMESTAMPTZ` | Время следующей попытки. |
| `locked_at` | `TIMESTAMPTZ` | Время захвата обработчиком. |
| `sent_at` | `TIMESTAMPTZ` | Время публикации. |
| `last_error` | `TEXT` | Последняя ошибка. |
| `created_at` | `TIMESTAMPTZ` | Время создания. |

Частичный индекс выбирает `PENDING` и `FAILED` по времени следующей попытки.

## Структуры параметров и результатов

### type AnalyticsSource

```go
type AnalyticsSource interface {
	Build(context.Context, models.Type, models.Filter, []string) ([][]string, error)
}
```

### type CreateInput

```go
type CreateInput struct {
	RequestedBy uuid.UUID
	Name        string
	Type        Type
	Format      Format
	Filter      Filter
	ActorRoles  []string
}
```

### type Download

```go
type Download struct {
	Report    *Report
	URL       string
	ExpiresAt time.Time
}
```

### type FileStorage

```go
type FileStorage interface {
	Upload(context.Context, uuid.UUID, uuid.UUID, []string, models.Artifact) (uuid.UUID, error)
	Download(context.Context, uuid.UUID, uuid.UUID, []string) (string, time.Time, error)
}
```

### type Generator

```go
type Generator struct {
}
```

### type Report

```go
type Report struct {
	ID          uuid.UUID
	RequestedBy uuid.UUID
	Name        string
	Type        Type
	Format      Format
	Status      Status
	Filter      Filter
	ActorRoles  []string
	FileID      *uuid.UUID
	Error       *string
	Attempts    int32
	CreatedAt   time.Time
	UpdatedAt   time.Time
	CompletedAt *time.Time
}
```

### type ReportRepository

```go
type ReportRepository interface {
	Create(context.Context, models.CreateInput) (*models.Report, error)
	Get(context.Context, uuid.UUID) (*models.Report, error)
	List(context.Context, models.ListFilter) ([]*models.Report, int64, error)
	Cancel(context.Context, uuid.UUID) (*models.Report, error)
	Retry(context.Context, uuid.UUID) (*models.Report, error)
	Claim(context.Context) (*models.Report, error)
	Complete(context.Context, uuid.UUID, uuid.UUID, int32) error
	Fail(context.Context, uuid.UUID, int32, string) error
}
```

### type ReportServiceStruct

```go
type ReportServiceStruct struct {
	repo      repository.ReportRepository
	source    AnalyticsSource
	files     FileStorage
	generator Generator
	logger    *zap.Logger
}
```

### type Service

```go
type Service struct {
	ReportService
	JobProcessor
}
```
