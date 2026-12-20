# Файловый сервис (File Service)

## Правила работы с актами

Обычный `DeleteFile` разрешён владельцу незакреплённого черновика, но не удаляет PDF или вложения, уже связанные с `work_report`, даже для администратора. Перепривязать такой файл к другому ресурсу нельзя. Только внутренняя компенсация Report с точным ID акта может поставить его файл в очередь очистки. Привязка проверяется под блокировкой в той же транзакции, что и пометка `DELETED`.

Внутренняя операция `LinkFile` с типом запроса `work_report_bundle` доступна только Report. Она привязывает уже подтверждённый PDF и все исходники за одну транзакцию; в базе сохраняется обычный тип ресурса `work_report`. Недоступный исходник или попытка взять его из другого акта отменяет всю привязку.

Автоматическое истечение действует на `PENDING_UPLOAD`; подтвердившийся `UPLOADED` не исчезает по возрасту: ссылка на вложение может уже находиться в очереди формирования акта.


## Ответственность

Метаданные файлов и безопасный доступ к S3-compatible object storage.

## Ключевое поведение

- Binary не проходит через gRPC: client загружает/скачивает его по presigned URL.
- Процесс: создание метаданных → PUT в S3 → подтверждение → связывание.
- Максимальный размер 25 MiB; README перечисляет JPEG/PNG/GIF/WebP/PDF/CSV/XLSX.
- Status включает `PENDING_UPLOAD`, `UPLOADED`, `LINKED`, `DELETED`, `QUARANTINED`.
- Создание, подтверждение загрузки, привязка, карантин и логическое удаление публикуются как `file.*` через transactional outbox; очистка просроченных загрузок также создаёт `file.deleted`.

## Зависимости

| Категория | Текущая реализация |
|---|---|
| Хранилища / внешние системы | PostgreSQL + S3-compatible storage/MinIO. |
| Синхронные взаимодействия | S3 API; Report использует File по gRPC. |
| Kafka | Издатель `files.events.v1`: PostgreSQL trigger → `outbox_events` → фоновый передатчик. Читатели: Notification, Audit, Analytics. |

## Эксплуатационная интерпретация

Перед запуском требуется миграция `20261116000100_create_event_outbox.sql` и
`KAFKA_BROKERS`. Событие сохраняется атомарно с метаданными; отправка в Kafka
повторяется при сбоях. Доставка — at-least-once со стабильным `event_id`.
Имена файлов, ключи объектов, контрольные суммы и подписанные URL в события не
включаются. Контракт и проверка описаны в [README сервиса](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/README.md#события-kafka).

## Функции

Полные сигнатуры и структуры параметров приведены в [справочнике функций File Service](https://automaticsystem.youtrack.cloud/articles/ACS-A-41/Kod-i-funkcii-File-Service).

### `New`

```go
func New(repo *repository.Repository, store *storage.S3, ttl time.Duration, logger *zap.Logger) *Service
```

Сохраняет репозиторий, клиент S3, срок действия ссылок и журнал в `Service`.
Проверку доступности зависимостей не выполняет.

### `Create`

```go
func (s *Service) Create(ctx context.Context, in models.CreateInput) (*models.PresignedFile, error)
```

1. Оставляет от имени только базовую часть пути, удаляет пробелы.
2. Нормализует тип содержимого в нижний регистр.
3. Проверяет владельца, имя, положительный размер не более 25 МиБ и разрешенный
   тип.
4. Создает UUID и ключ вида `owner/id/name`.
5. Получает подписанную ссылку загрузки с типом и контрольной суммой.
6. Записывает метаданные со статусом `PENDING_UPLOAD`.
7. Возвращает файл, ссылку и вычисленный срок действия.

Если сервис не получил подписанную ссылку, строка метаданных не создаётся.

### `Confirm`

```go
func (s *Service) Confirm(ctx context.Context, id, actor uuid.UUID, privileged bool) (*models.File, error)
```

Загружает файл и разрешает действие владельцу либо привилегированному
пользователю. Через `Stat` получает фактический размер и тип. При несовпадении
пытается перевести запись в `QUARANTINED`, записывает возможную ошибку этой
попытки и возвращает ошибку несоответствия. При совпадении переводит запись в
`UPLOADED`.

### `Link`

```go
func (s *Service) Link(ctx context.Context, id, actor uuid.UUID, privileged bool, in models.LinkInput) (*models.File, error)
```

Проверяет вид и UUID ресурса и права на файл. Сохраняет привязку в PostgreSQL, не перемещая объект в S3. Материалы акта нельзя перепривязать к другому ресурсу.

### `Download`

```go
func (s *Service) Download(ctx context.Context, id, actor uuid.UUID, privileged bool) (*models.PresignedFile, error)
```

Проверяет существование файла и права владельца, получает подписанную ссылку
скачивания и возвращает ее вместе с метаданными и сроком действия.

### `Delete`

```go
func (s *Service) Delete(ctx context.Context, id, actor uuid.UUID, privileged bool) error
```

Проверяет права и привязку. Транзакция скрывает метаданные и записывает задачу для асинхронного удаления из S3. Сбой S3 не возвращает документ в пользовательский список.

### `List`

```go
func (s *Service) List(ctx context.Context, typ string, id, actor uuid.UUID, privileged bool) ([]*models.File, error)
```

Читает файлы, связанные с видом `typ` и идентификатором `id`.
Привилегированному пользователю возвращает список сразу. Для обычного
пользователя проверяет владельца каждого файла и отклоняет весь ответ, если
найден хотя бы один чужой файл.

### `IsNotFound`

```go
func IsNotFound(err error) bool
```

Возвращает результат `errors.Is(err, pgx.ErrNoRows)`, позволяя обработчику
преобразовать отсутствие строки в транспортную ошибку «не найдено».

## Источники

- [README сервиса](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/README.md)
- [Точка запуска и реализации](https://github.com/FIZZI-77/automatic_system/blob/test/File_Service/src/cmd/server/main.go)
- [Проверенная карта взаимодействий](https://github.com/FIZZI-77/automatic_system/blob/test/docs/architecture/code-interactions.md)
