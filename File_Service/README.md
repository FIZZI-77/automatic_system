# Файловый сервис (File Service)

## Правила работы с актами

Обычный `DeleteFile` разрешён владельцу незакреплённого черновика, но не удаляет PDF или вложения, уже связанные с `work_report`, даже для администратора. Перепривязать такой файл к другому ресурсу нельзя. Только внутренняя компенсация Report с точным ID акта может поставить его файл в очередь очистки. Привязка проверяется под блокировкой в той же транзакции, что и пометка `DELETED`.

### Привязка PDF и исходников к акту

После загрузки и подтверждения PDF сервис Report вызывает внутренний gRPC-метод
`LinkFile` с типом запроса `work_report_bundle`. В `file_id` он передаёт UUID PDF,
в `resource_id` — UUID акта. UUID каждого исходного вложения передаётся отдельным
значением метаданных gRPC `x-work-report-attachment-id` (до 20 значений). Для акта
без исходников эти метаданные не нужны.

File связывает PDF и вложения с актом одной транзакцией. В базе у всех файлов
сохраняется обычный тип ресурса `work_report`. Если хоть один файл недоступен
или связан с другим актом, запрос не привязывает ни одного файла. Повтор
успешной привязки того же набора к тому же акту допустим.

Совместимость проверяют с обеих сторон: `TestReportBundleUpload` в Report
проверяет отправку подтверждённого PDF и UUID вложений, а сценарий
`TestResourceLinkCapabilityAndMixedOwnerList/report_bundle` в File проверяет
откат при недоступном вложении и повтор успешной привязки в PostgreSQL.
При обновлении сначала выкатывают File с поддержкой этого типа запроса,
затем Report: версия File без этой поддержки отклонит запрос.

Автоматическое истечение действует на `PENDING_UPLOAD`; подтвердившийся `UPLOADED` не исчезает по возрасту: ссылка на вложение может уже находиться в очереди формирования акта.


## Общее описание и общий принцип работы

`File_Service` хранит метаданные файлов в PostgreSQL, а содержимое — в
S3-совместимом хранилище. Двоичные данные не проходят через gRPC: сервис выдает
временную подписанную ссылку, по которой клиент загружает или скачивает объект
напрямую.

Удаление сначала атомарно скрывает метаданные (`DELETED`) и сохраняет задачу
в `file_deletion_jobs`. Фоновая очистка раз в минуту повторяет удаление S3;
неудачная задача сохраняет ошибку и число попыток. Повтор запроса владельцем
безопасен. Физическое удаление ожидает окончания ранее выданного PUT URL,
включая уже подтверждённые файлы, чтобы поздний PUT не создал объект снова.
Истечение подписи сохраняется в `upload_expires_at`; старые записи без этого
поля получают консервативное окно в семь дней от создания.

Неподтверждённые загрузки удаляются через час после истечения подписи. При
остановке процесса очередь остаётся в PostgreSQL. Перед запуском новой версии
нужна миграция `20261029000110_create_file_deletion_jobs_table.sql`; её откат запрещён, пока
в очереди есть задачи. `PRESIGN_TTL` должен быть положительным и не превышать
семь дней. Тесты восстановления используют `RECOVERY_TEST_DATABASE_URL` и
изолированные временные схемы PostgreSQL.

Порядок загрузки: `Create` создает метаданные и ссылку, клиент выполняет
`PUT`, `Confirm` сверяет фактические размер и тип, затем `Link` связывает
файл с предметной сущностью. Максимальный размер равен 25 МиБ. Разрешены JPEG,
PNG, GIF, WebP, PDF, CSV и XLSX. Изменения метаданных публикуются через outbox.
 
## События Kafka

**Издатель `files.events.v1` — File_Service.** PostgreSQL-триггер
`files_event_outbox` сохраняет событие в `outbox_events` в той же транзакции,
что и изменение метаданных. Фоновый передатчик запускается из
[outbox.go](src/cmd/server/outbox.go) вместе с сервисом.

| Тип события | Когда создаётся |
|---|---|
| `file.created` | Сохранены метаданные и подготовлена загрузка; содержимое ещё не подтверждено. |
| `file.uploaded` | Загрузка подтверждена, статус стал `UPLOADED`. |
| `file.linked` | Файл связан с ресурсом или изменена его привязка. |
| `file.quarantined` | Ожидающий загрузки файл переведён в карантин. |
| `file.deleted` | Файл логически удалён, в том числе при очистке просроченной загрузки. Это не подтверждение физического удаления из S3. |

Повторная привязка к тому же ресурсу и повторное логическое удаление новых
событий не создают. Файловые события читают Notification, Audit и Analytics;
Notification по-прежнему отбирает пользовательские события через
`isUserFacingEvent` и не создаёт уведомления из типов `file.*`.

Kafka key — ID файла. JSON содержит `event_id`, `event_type`,
`event_version=1`, `occurred_at`, `entity_type=file`, `entity_id`, `file_id`,
`owner_user_id`, `resource_type`, `resource_id`, `status`, `content_type`, `size`.
Имя файла, `object_key`, checksum и подписанные URL не передаются.

Перед запуском нужно применить
[миграцию outbox](scheme/20261116000100_create_event_outbox.sql), задать
`KAFKA_BROKERS` и создать топик через `kafka-init`. Compose и Helm содержат
настройки брокеров. Исторические записи автоматически не публикуются.

Доставка — at-least-once: строка отмечается отправленной только после
подтверждения Kafka; при сбоях повторяются отправки с тем же ID и временем
события, с задержкой до 256 секунд. Неотправленные строки сохраняются при
перезапуске. Повторы исключают потребители по `event_id`.

Проверки атомарности, повторов и восстановления передатчика используют
изолированную схему PostgreSQL. Из каталога File_Service:

```powershell
$env:OUTBOX_TEST_DATABASE_URL = "postgres://user:password@localhost:5432/test_db?sslmode=disable"
go test -tags=integration -v ./src/infrastructure/outboxrelay
```

Без `OUTBOX_TEST_DATABASE_URL` эти проверки пропускаются. В CI они подключены
к PostgreSQL; команды диагностики очереди приведены в
[Troubleshooting](../wiki/Troubleshooting.md#5-kafka-events-пропали).

## Модели

### `Status`

| Значение | Назначение |
|---|---|
| `PENDING_UPLOAD` | Метаданные созданы, загрузка еще не подтверждена. |
| `UPLOADED` | Объект проверен. |
| `LINKED` | Файл связан с предметной сущностью. |
| `DELETED` | Файл логически удален. |
| `QUARANTINED` | Размер или тип загруженного объекта не совпал с заявленными. |

### `File`

| Поле | Тип Go | Назначение |
|---|---|---|
| `ID` | `uuid.UUID` | Идентификатор файла. |
| `OwnerUserID` | `uuid.UUID` | Пользователь-владелец. |
| `ResourceType` | `*string` | Вид связанной сущности. |
| `ResourceID` | `*uuid.UUID` | Идентификатор связанной сущности. |
| `Name` | `string` | Безопасное базовое имя файла. |
| `ContentType` | `string` | Заявленный тип содержимого. |
| `Size` | `int64` | Размер в байтах. |
| `Checksum` | `string` | Контрольная сумма, передаваемая хранилищу. |
| `ObjectKey` | `string` | Внутренний ключ объекта; скрыт из JSON. |
| `Status` | `Status` | Текущее состояние. |
| `CreatedAt` | `time.Time` | Время создания. |
| `UpdatedAt` | `time.Time` | Время последнего изменения. |

### `CreateInput`

Входные данные для создания метаданных файла и получения ссылки на загрузку.

| Поле | Тип Go | Назначение |
|---|---|---|
| `OwnerUserID` | `uuid.UUID` | Владелец нового файла. |
| `Name` | `string` | Исходное имя. |
| `ContentType` | `string` | Ожидаемый тип содержимого. |
| `Size` | `int64` | Ожидаемый размер. |
| `Checksum` | `string` | Контрольная сумма. |

### `LinkInput`

Входные данные для привязки уже загруженного файла к предметной сущности.

| Поле | Тип Go | Назначение |
|---|---|---|
| `ResourceType` | `string` | Вид предметной сущности. |
| `ResourceID` | `uuid.UUID` | Идентификатор сущности. |

### `PresignedFile`

Результат операции, которая вместе с метаданными возвращает ограниченную по времени ссылку на объектное хранилище.

| Поле | Тип Go | Назначение |
|---|---|---|
| `File` | `*File` | Метаданные файла. |
| `URL` | `string` | Временная подписанная ссылка. |
| `ExpiresAt` | `time.Time` | Момент окончания действия ссылки. |

## Функции

Имя функции открывает её реализацию в ветке `test`; структуры параметров и результатов описаны в конце README.

### func [New](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L31)

```go
func New(repo *repository.Repository, store objectStorage, ttl time.Duration, logger *zap.Logger) *Service
```

Типы: [Repository](#type-repository), [S3](#type-s3), [Service](#type-service).

Структуры: [S3](#type-s3).

Сохраняет репозиторий, клиент S3, срок действия ссылок и журнал в `Service`.
Проверку доступности зависимостей не выполняет.

### func (*Service) [Create](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L40)

```go
func (s *Service) Create(ctx context.Context, in models.CreateInput) (*models.PresignedFile, error)
```

Типы: [CreateInput](#type-createinput), [PresignedFile](#type-presignedfile), [Service](#type-service).

Структуры: [CreateInput](#type-createinput), [PresignedFile](#type-presignedfile).

1. Оставляет от имени только базовую часть пути, удаляет пробелы.
2. Нормализует тип содержимого в нижний регистр.
3. Проверяет владельца, имя, положительный размер не более 25 МиБ и разрешенный
   тип.
4. Создает UUID и ключ вида `owner/id/name`.
5. Получает подписанную ссылку загрузки с типом, размером и контрольной суммой.
6. Записывает метаданные со статусом `PENDING_UPLOAD` и сроком действия подписи.
7. Возвращает файл, ссылку и вычисленный срок действия.

Если получение ссылки не удалось, метаданные в базу не записываются.

### func (*Service) [Confirm](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L67)

```go
func (s *Service) Confirm(ctx context.Context, id, actor uuid.UUID, privileged bool) (*models.File, error)
```

Типы: [File](#type-file), [Service](#type-service).

Структуры: [File](#type-file).

Загружает файл и разрешает действие владельцу либо привилегированному
пользователю. Через `Stat` получает фактический размер и тип. При несовпадении
пытается перевести запись в `QUARANTINED`, записывает возможную ошибку этой
попытки и возвращает ошибку несоответствия. При совпадении переводит запись в
`UPLOADED`.

### func (*Service) [Link](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L97)

```go
func (s *Service) Link(ctx context.Context, id, actor uuid.UUID, privileged bool, in models.LinkInput) (*models.File, error)
```

Типы: [File](#type-file), [LinkInput](#type-linkinput), [Service](#type-service).

Структуры: [LinkInput](#type-linkinput), [File](#type-file).

Проверяет вид и UUID ресурса и права на файл. Нормализует вид ресурса для имени
каталога: оставляет латинские буквы, цифры, `-` и `_`, остальные символы
заменяет на `-`. Новый ключ имеет вид
`resource-type/resource-id/file-id-name`. Перемещает объект и обновляет
метаданные. Если обновление базы не удалось, пытается переместить объект
обратно. Если ключ уже совпадает, повторное перемещение не выполняется.

### func (*Service) [Download](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L110)

```go
func (s *Service) Download(ctx context.Context, id, actor uuid.UUID, scope ReadScope) (*models.PresignedFile, error)
```

Типы: [PresignedFile](#type-presignedfile), [Service](#type-service).

Структуры: [PresignedFile](#type-presignedfile).

Для файлов акта нужны права на заявку: Gateway запрашивает список актов в Ticket с текущими правами пользователя. Для диспетчера проверяется рабочее подразделение, для сотрудника — назначенная бригада, для жителя — его заявка. File сверяет разрешённый ID акта с привязкой в своей базе и только затем подписывает URL. Одна лишь роль диспетчера или знание идентификатора не дают ссылку. Администратору доступна любая готовая запись; непривязанный файл доступен владельцу. Внутреннее скачивание готового аналитического экспорта ограничено конкретным FileID из Report.

### func (*Service) [Delete](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L135)

```go
func (s *Service) Delete(ctx context.Context, id, actor uuid.UUID, privileged bool) error
```

Типы: [Service](#type-service).

Проверяет права, затем одной SQL-операцией скрывает метаданные и сохраняет
задачу удаления объекта. Физическая очистка S3 повторяется фоновым обработчиком.

### func (*Service) [List](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L148)

```go
func (s *Service) List(ctx context.Context, typ string, id, actor uuid.UUID, scope ReadScope) ([]*models.File, error)
```

Типы: [File](#type-file), [Service](#type-service).

Структуры: [File](#type-file).

Для `work_report` список возвращается только при разрешении на конкретный акт или администратору. В Gateway запросите `GET /files/list?resource_type=work_report&resource_id=<акт>&ticket_id=<заявка>`. Для ссылки используйте `GET /files/download-url?file_id=<файл>&ticket_id=<заявка>&work_report_id=<акт>`. Если Ticket недоступен или акт не принадлежит заявке, ссылка не выдаётся. Для других типов обычный пользователь видит только собственные файлы.

### func [IsNotFound](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/core/service/service.go#L164)

```go
func IsNotFound(err error) bool
```

Возвращает результат `errors.Is(err, pgx.ErrNoRows)`, позволяя обработчику
преобразовать отсутствие строки в транспортную ошибку «не найдено».

## Структура БД

### `files` — метаданные файлов

| Поле | Тип PostgreSQL | Назначение и ограничения |
|---|---|---|
| `id` | `UUID` | Первичный ключ, создаваемый сервисом. |
| `owner_user_id` | `UUID` | Владелец; обязателен. |
| `resource_type` | `VARCHAR(64)` | Вид связанной сущности. |
| `resource_id` | `UUID` | Идентификатор связанной сущности. |
| `name` | `VARCHAR(255)` | Имя файла; обязательно. |
| `content_type` | `VARCHAR(127)` | Тип содержимого; обязателен. |
| `size` | `BIGINT` | Размер в байтах, строго больше нуля. |
| `checksum` | `VARCHAR(128)` | Контрольная сумма; обязательна. |
| `object_key` | `VARCHAR(512)` | Уникальный ключ в S3. |
| `status` | `VARCHAR(32)` | Одно из пяти значений `Status`; по умолчанию `PENDING_UPLOAD`. |
| `created_at` | `TIMESTAMPTZ` | Время создания. |
| `updated_at` | `TIMESTAMPTZ` | Время изменения. |
| `deleted_at` | `TIMESTAMPTZ` | Время логического удаления. |

Ограничение требует, чтобы `resource_type` и `resource_id` либо оба были
заданы, либо оба отсутствовали. Частичные индексы ускоряют список владельца для
неудаленных файлов и список связанных файлов со статусом `LINKED`.

## Структуры параметров и результатов

### type CreateInput

```go
type CreateInput struct {
	OwnerUserID uuid.UUID `json:"owner_user_id"`
	Name        string    `json:"name"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	Checksum    string    `json:"checksum"`
}
```

### type File

```go
type File struct {
	ID           uuid.UUID  `json:"id"`
	OwnerUserID  uuid.UUID  `json:"owner_user_id"`
	ResourceType *string    `json:"resource_type,omitempty"`
	ResourceID   *uuid.UUID `json:"resource_id,omitempty"`
	Name         string     `json:"name"`
	ContentType  string     `json:"content_type"`
	Size         int64      `json:"size"`
	Checksum     string     `json:"checksum"`
	ObjectKey    string     `json:"-"`
	Status       Status     `json:"status"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}
```

### type LinkInput

```go
type LinkInput struct {
	ResourceType string    `json:"resource_type"`
	ResourceID   uuid.UUID `json:"resource_id"`
}
```

### type PresignedFile

```go
type PresignedFile struct {
	File      *File     `json:"file"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}
```

### type Repository

```go
type Repository struct {
	writeDB *pgxpool.Pool
	readDB  *pgxpool.Pool
}
```

### type S3

```go
type S3 struct {
	client  *s3.Client
	presign *s3.PresignClient
	bucket  string
}
```

### type Service

```go
type Service struct {
	repo   *repository.Repository
	store  *storage.S3
	ttl    time.Duration
	logger *zap.Logger
}
```
