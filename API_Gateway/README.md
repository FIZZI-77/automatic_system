# API-шлюз (API Gateway)

## Общее описание и общий принцип работы

`API Gateway` — единая внешняя HTTP-точка системы. Он принимает JSON-запрос, проверяет заголовки и права, преобразует данные в сообщения gRPC, вызывает нужный внутренний сервис и переводит ответ обратно в JSON. Шлюз не хранит предметные данные и не заменяет бизнес-правила целевых сервисов.

Обработка защищенного запроса проходит так:

1. `RequestID` принимает или создает `X-Request-ID` и добавляет его в контекст и ответ.
2. `IdempotencyKey` переносит `Idempotency-Key` в контекст gRPC.
3. Ограничитель частоты использует Redis и ключ клиента или пользователя.
4. `RequestLogger` записывает структурированные сведения о запросе.
5. `AuthMiddleware` извлекает Bearer JWT, проверяет подпись, алгоритм, издателя, получателя и срок действия.
6. Обработчик разбирает JSON, берет идентификатор и роли только из проверенного контекста, создает gRPC-запрос и вызывает внутренний сервис.
7. `handleGRPCError` переводит код gRPC в безопасный HTTP-ответ без внутренних деталей.

Глобальное ограничение — 300 запросов в минуту с запасом 100; проверки состояния исключены. Для публичных операций авторизации действует отдельный предел 20/мин с запасом 10 по адресу клиента и пути, для защищенных операций авторизации — 30/мин с запасом 10 по пользователю и пути.

## Модели

Назначение `/tickets/assign-brigade` выполняется через резервирование и
подтверждение Dispatch. HTTP-ответ по-прежнему содержит `ticket`, но операция
теперь требует пригодную бригаду, её координаты и доступный Routing Service.
Автор определяется из JWT, комментарий ограничен 1000 символами и сохраняется
для восстановления подтверждения. Прямой gRPC `Ticket.AssignBrigade` в mesh
для Gateway закрыт; его вызывает Dispatch после проверки резерва.
Повтор после потерянного ответа возвращает уже назначенную той же бригаде
заявку или возобновляет собственный совпадающий резерв. Чужой резерв остаётся
конфликтом.

Модели в каталоге `models` являются внешними HTTP-представлениями. Они не создают отдельную предметную модель и не сохраняются шлюзом. Имена `Request` описывают тело запроса, имена `Response` — JSON-ответ, а сущности без суффикса — представление ответа внутреннего сервиса.

### Общие правила полей

| Поле или группа | Назначение |
|---|---|
| `id`, `*_id` | Строковые UUID сущностей. Значения пользователя и ролей для защищенных операций берутся из JWT, а не из доверяемого клиентского поля. |
| `limit`, `offset` | Размер страницы и смещение; окончательные ограничения проверяет целевой сервис. |
| `created_at`, `updated_at`, `*_at` | Время в строковом или Unix-представлении, преобразуемое соответствующим модулем. |
| поля-указатели | Отличают отсутствующее значение от явного нуля, `false` или пустой операции очистки. |
| `actor_*` | Не принимаются как доверенные данные: формируются шлюзом из контекста авторизации. |

### Авторизация — `models/auth.go`

| Модель | Поля и назначение |
|---|---|
| `RegisterRequest` | `Email`, `Password`, `DeviceID`, `DeviceName` — учетные данные и устройство регистрации. |
| `RegisterResponse` | идентификатор пользователя и признак необходимости подтверждения. |
| `LoginRequest` | адрес почты, пароль, устройство и сведения клиента. |
| `LoginResponse` | доступный и обновляющий токены, срок, сеанс и пользователь. |
| `RefreshRequest`, `RefreshResponse` | обновляющий токен/сеанс и новая пара токенов. |
| `LogoutResponse`, `LogoutAllResponse` | результат завершения одного или всех сеансов. |
| `MeResponse` | идентификатор, почта, состояние подтверждения и роли пользователя. |
| `ChangePasswordRequest` | старый и новый пароль. |
| `SendVerificationEmailRequest`, `VerifyEmailRequest` | адрес или одноразовый токен подтверждения. |
| `RequestPasswordResetRequest`, `ResetPasswordRequest` | адрес почты либо токен и новый пароль. |
| `ErrorResponse`, `ValidationErrorResponse` | безопасный код, сообщение и сведения об ошибках проверки. |

### Заявки — `models/ticket.go`

| Модель | Поля и назначение |
|---|---|
| `TicketCategory` | идентификатор, код, название, описание, активность и времена. |
| `Ticket` | заявка, подразделение, категория, автор, бригада, объект, текст, состояние, приоритет, адрес, координаты, времена переходов, `ticket_type` и `incident_id`. |
| `CreateRequestRequest`, `CreateRequestResponse` | создание обычной заявки с автоматическим поиском либо созданием инцидента и признаком найденного дубля. |
| `AttachRequestRequest`, `DetachRequestRequest` | присоединение части к инциденту и отсоединение с обязательной причиной. |
| `ListIncidentRequestsRequest`, `ListIncidentRequestsResponse` | состав инцидента, общее и выполненное количество частей, число департаментов, признаки составного и полностью завершенного инцидента. |
| `TicketStatusHistory` | прежнее/новое состояние, автор, комментарий и время. |
| `CreateTicketRequest` | подразделение, категория, заголовок, описание, приоритет, адрес, координаты и необязательный `AssetID`. |
| `GetTicketRequest` | `TicketID`. |
| `ListTicketRequest` | фильтры, период, сортировка и страница. |
| `UpdateTicketRequest` | изменяемые поля заявки и необязательная связь с объектом. |
| `ChangeTicketStatusRequest`, `AssignBrigadeRequest`, `CancelTicketRequest`, `CompleteTicketRequest` | идентификаторы, новое состояние/бригада, комментарий или причина. |
| `GetTicketStatusHistoryRequest` | заявка и страница истории. |
| `WorkReport`, `CreateWorkReportRequest`, `ListWorkReportsRequest` | отчет, описание, файлы, признак итогового отчета и получение списка. |
| запросы категорий | создание, получение, список, изменение и удаление категории. |
| ответы | содержат соответствующую заявку, категорию, отчет, список и `Total`. |

### Бригады — `models/brigade.go`

| Группа моделей | Поля и назначение |
|---|---|
| `Brigade`, `BrigadeResponse`, `ListBrigadesResponse` | подразделение, название, описание, состояние, специализация, времена и список с общим количеством. |
| `BrigadeMember` | пользователь, профиль, роль, активность, личная доступность и времена участия. |
| `Skill`, `BrigadeSkill` | справочник навыков и связь с бригадой. |
| `BrigadeSchedule`, `BrigadeScheduleItem` | день недели, начало, конец, часовой пояс и период действия. |
| `BrigadeZone` | бригада, подразделение, название, GeoJSON, приоритет и активность. |
| модели истории | переходы состояния бригады, состава, ролей и доступности с причиной, автором и временем. |
| запросы бригады | создание, получение, список, изменение, деактивация, архивирование, состояние и история. |
| запросы состава | добавление/удаление, роль, доступность, список, история и поиск по пользователю. |
| запросы навыков | создание/изменение/деактивация справочника и добавление/удаление навыка бригады. |
| запросы расписания и зон | замена/чтение расписания, создание/изменение/удаление зон, проверка точки и поиск подходящих бригад. |

### Профили — `models/profile.go`

| Группа моделей | Поля и назначение |
|---|---|
| `UserProfile` | пользователь, имя, телефон, изображение, способ связи и времена. |
| `WorkProfile`, `WorkProfileDetails` | подразделение, табельный номер, должность, состояние и объединенные личные данные. |
| `WorkProfileStatusHistory` | переход, причина, автор, запрос и время. |
| `CertificationType`, `CertificationTypeSkill` | вид сертификата и выдаваемые им навыки. |
| `WorkProfileCertification` | реквизиты, даты, состояние, файл, проверяющий и причина отказа. |
| `WorkProfileSkillGrant`, `EffectiveWorkProfileSkills` | навык, источник, уровень, срок и действующие выдачи. |
| запросы личного профиля | создание, поиск, собственный профиль, список и изменение. |
| запросы рабочего профиля | создание, поиск, список, изменение, подразделение, состояние и история. |
| запросы квалификаций | справочник, связи навыков, загрузка/проверка/отзыв сертификатов и ручные навыки. |
| ответы | соответствующие сущности, списки, общие количества и отсутствующие навыки. |

### Остальные предметные модули

| Файл | Модели и поля |
|---|---|
| `models/department.go` | `Department` и запросы создания, получения, списка, изменения, удаления: идентификатор, название, описание, состояние, сортировка и страница. |
| `models/location.go` | `Position`, `CurrentLocation`, `GeoZone`, `NearbyBrigade` и запросы записи, истории, поиска рядом и управления зонами: субъект, координаты, последовательность, скорость, точность, время и GeoJSON. |
| `models/routing.go` | точки, ограничения транспорта, параметры, кандидаты и запросы построения маршрута/матрицы, ранжирования, сохранения, перерасчета, состояния и списка. |
| `models/dispatch.go` | запросы предварительного подбора, резервирования, подтверждения, автоматического назначения, чтения, списка и отмены; содержат заявку, бригаду, срок резерва, причину и страницу. |
| `models/asset.go` | идентификаторы объекта, создание/изменение, состояние, поиск рядом, происшествия, ремонты, осмотры, планы обслуживания и перерасчет риска. |
| `models/file.go` | `File` и запросы загрузки, привязки, получения ссылки, списка и удаления: владелец, имя, MIME-тип, размер, контрольная сумма, хранилище и ресурс. |
| `models/sla.go` | правила, заявка и запросы создания/изменения/удаления/списка: категория, приоритет, сроки реакции/решения, активность и страница. |
| `models/notification.go` | список уведомлений, прочтение, настройки каналов, устройство, шаблон и доставки. |
| `models/audit.go` | получение записи и список по исполнителю, действию, сущности, времени и странице. |
| `models/analytics.go` | общий фильтр времени/подразделения/категории/приоритета и запросы срезов, объектов и задержек. |
| `models/report.go` | создание, получение и список формируемых файлов отчета. |

Подробная семантика предметных полей находится в README соответствующего сервиса; шлюз сохраняет эти значения при преобразовании HTTP в gRPC.

### Полный указатель транспортных структур

Ниже перечислены все структуры каталога `models`. Указатель дополняет таблицы выше: точный состав полей определяется указанным файлом, а их предметное назначение раскрыто в соответствующем разделе и README целевого сервиса.

| Файл | Структуры |
|---|---|
| `models/analytics.go` | `AnalyticsFilter`, `AnalyticsRequest`, `OperationalLatencyRequest`, `AnalyticsBreakdownRequest`, `AssetAnalyticsRequest`. |
| `models/asset.go` | `AssetIDRequest`, `ResolveAssetRequest`, `CreateAssetRequest`, `UpdateAssetRequest`, `ChangeAssetStatusRequest`, `ListAssetsRequest`, `NearbyAssetsRequest`, `AssetIncidentRequest`, `AssetRepairRequest`, `AssetInspectionRequest`, `MaintenancePlanRequest`, `DueMaintenanceRequest`, `RecalculateAssetRisksRequest`. |
| `models/audit.go` | `GetAuditEntryRequest`, `ListAuditEntriesRequest`. |
| `models/auth.go` | `RegisterRequest`, `RegisterResponse`, `LoginRequest`, `LoginResponse`, `RefreshRequest`, `RefreshResponse`, `LogoutResponse`, `LogoutAllResponse`, `MeResponse`, `ChangePasswordRequest`, `ChangePasswordResponse`, `SendVerificationEmailRequest`, `SendVerificationEmailResponse`, `VerifyEmailRequest`, `VerifyEmailResponse`, `RequestPasswordResetRequest`, `RequestPasswordResetResponse`, `ResetPasswordRequest`, `ResetPasswordResponse`, `ErrorResponse`, `ValidationErrorResponse`. |
| `models/department.go` | `Department`, `CreateDepartmentRequest`, `CreateDepartmentResponse`, `GetDepartmentByIDRequest`, `GetDepartmentByIDResponse`, `ListDepartmentsRequest`, `ListDepartmentsResponse`, `UpdateDepartmentRequest`, `UpdateDepartmentResponse`, `DeleteDepartmentRequest`, `DeleteDepartmentResponse`. |
| `models/dispatch.go` | `PreviewDispatchRequest`, `ReserveBrigadeRequest`, `ConfirmDispatchRequest`, `AutoDispatchRequest`, `GetDispatchRequest`, `ListDispatchesRequest`, `CancelDispatchRequest`. |
| `models/file.go` | `File`, `CreateFileUploadRequest`, `LinkFileRequest`, `FileIDRequest`, `ListResourceFilesRequest`. |
| `models/location.go` | `Position`, `CurrentLocation`, `GeoZone`, `NearbyBrigade`, `RecordPositionRequest`, `GetCurrentLocationRequest`, `GetCurrentLocationsRequest`, `ListPositionHistoryRequest`, `FindNearbyBrigadesRequest`, `CreateGeoZoneRequest`, `UpdateGeoZoneRequest`, `DeleteGeoZoneRequest`, `ListGeoZonesRequest`, `CheckPointInZonesRequest`. |
| `models/notification.go` | `NotificationListRequest`, `NotificationIDRequest`, `NotificationPreferencesRequest`, `RegisterDeviceRequest`, `DeleteDeviceRequest`, `UpsertNotificationTemplateRequest`, `ListNotificationTemplatesRequest`, `ListDeliveriesRequest`. |
| `models/report.go` | `CreateReportRequest`, `GetReportRequest`, `ListReportsRequest`. |
| `models/routing.go` | `RoutingPoint`, `RoutingVehicleConstraints`, `RoutingOptions`, `BuildRouteRequest`, `BuildMatrixRequest`, `RoutingCandidate`, `RankCandidatesRequest`, `CreateRoutingRouteRequest`, `GetRoutingRouteRequest`, `RecalculateRoutingRouteRequest`, `SetRoutingRouteStatusRequest`, `ListRoutingRoutesRequest`. |
| `models/sla.go` | `CreateSLARuleRequest`, `UpdateSLARuleRequest`, `SLAIDRequest`, `TicketIDRequest`, `ListSLARulesRequest`, `ListTicketSLAsRequest`. |
| `models/ticket.go` | `TicketCategory`, `Ticket`, `TicketStatusHistory`, `CreateTicketRequest`, `CreateTicketResponse`, `GetTicketRequest`, `GetTicketResponse`, `ListTicketRequest`, `ListTicketResponse`, `UpdateTicketRequest`, `UpdateTicketResponse`, `ChangeTicketStatusRequest`, `ChangeTicketStatusResponse`, `AssignBrigadeRequest`, `AssignBrigadeResponse`, `CancelTicketRequest`, `CancelTicketResponse`, `CompleteTicketRequest`, `CompleteTicketResponse`, `GetTicketStatusHistoryRequest`, `GetTicketStatusHistoryResponse`, `WorkReport`, `CreateWorkReportRequest`, `ListWorkReportsRequest`, `CreateCategoryRequest`, `CreateCategoryResponse`, `GetCategoryRequest`, `GetCategoryResponse`, `ListCategoriesRequest`, `ListCategoriesResponse`, `UpdateCategoryRequest`, `UpdateCategoryResponse`, `DeleteCategoryRequest`, `DeleteCategoryResponse`. |

Структуры `models/brigade.go` сгруппированы так: предметные данные — `Brigade`, `BrigadeMember`, `Skill`, `BrigadeSkill`, `BrigadeSchedule`, `BrigadeScheduleItem`, `BrigadeZone`, `BrigadeStatusHistory`, `BrigadeMemberHistory`, `BrigadeMemberStatusHistory`; запросы — `CreateBrigadeRequest`, `GetBrigadeByIDRequest`, `ListBrigadesRequest`, `UpdateBrigadeRequest`, `BrigadeReasonRequest`, `SetBrigadeStatusRequest`, `BrigadePageRequest`, `AddBrigadeMemberRequest`, `BrigadeMemberMutationRequest`, `ChangeBrigadeMemberRoleRequest`, `SetBrigadeMemberAvailabilityRequest`, `ListBrigadeMembersRequest`, `BrigadeMemberHistoryRequest`, `GetBrigadeByUserIDRequest`, `CreateSkillRequest`, `UpdateSkillRequest`, `IDRequest`, `ListSkillsRequest`, `BrigadeSkillRequest`, `ListBrigadeSkillsRequest`, `SetBrigadeScheduleRequest`, `ListBrigadeScheduleRequest`, `CreateBrigadeZoneRequest`, `UpdateBrigadeZoneRequest`, `ListBrigadeZonesRequest`, `CheckBrigadeCoversPointRequest`, `FindBrigadesByPointRequest`, `GetAvailableBrigadesRequest`, `CheckBrigadeCanHandleTicketRequest`; ответы — `BrigadeResponse`, `ListBrigadesResponse`, `BrigadeMemberResponse`, `ListBrigadeMembersResponse`, `BrigadeStatusHistoryResponse`, `BrigadeMemberHistoryResponse`, `BrigadeMemberStatusHistoryResponse`, `GetBrigadeByUserIDResponse`, `SkillResponse`, `ListSkillsResponse`, `BrigadeSkillResponse`, `ListBrigadeSkillsResponse`, `BrigadeScheduleResponse`, `BrigadeZoneResponse`, `ListBrigadeZonesResponse`, `CheckBrigadeCoversPointResponse`, `CheckBrigadeCanHandleTicketResponse`.

Структуры `models/profile.go` сгруппированы так: предметные данные — `UserProfile`, `WorkProfile`, `WorkProfileDetails`, `WorkProfileStatusHistory`, `CertificationType`, `CertificationTypeSkill`, `WorkProfileCertification`, `WorkProfileSkillGrant`, `EffectiveWorkProfileSkills`; запросы — `CreateUserProfileRequest`, `GetUserProfileByIDRequest`, `GetUserProfileByUserIDRequest`, `ListUserProfilesRequest`, `UpdateUserProfileRequest`, `CreateWorkProfileRequest`, `GetWorkProfileByIDRequest`, `GetWorkProfileByUserIDRequest`, `ListWorkProfilesRequest`, `UpdateWorkProfileRequest`, `DeactivateWorkProfileRequest`, `ChangeWorkProfileDepartmentRequest`, `SetWorkProfileStatusRequest`, `WorkProfileStatusHistoryRequest`, `ResolveWorkingDepartmentRequest`, `CheckProfileCanJoinBrigadeRequest`, `CreateCertificationTypeRequest`, `UpdateCertificationTypeRequest`, `ListCertificationTypesRequest`, `CertificationTypeSkillRequest`, `ListCertificationTypeSkillsRequest`, `UploadWorkProfileCertificationRequest`, `CertificationIDRequest`, `RejectWorkProfileCertificationRequest`, `RevokeWorkProfileCertificationRequest`, `ExpireWorkProfileCertificationsRequest`, `ListWorkProfileCertificationsRequest`, `GrantManualWorkProfileSkillRequest`, `RevokeWorkProfileSkillGrantRequest`, `ListEffectiveWorkProfileSkillsRequest`, `BatchListEffectiveWorkProfileSkillsRequest`, `CheckWorkProfileHasSkillsRequest`; ответы — `UserProfileResponse`, `ListUserProfilesResponse`, `WorkProfileDetailsResponse`, `ListWorkProfilesResponse`, `WorkProfileStatusHistoryResponse`, `ResolveWorkingDepartmentResponse`, `CheckProfileCanJoinBrigadeResponse`, `CertificationTypeResponse`, `ListCertificationTypesResponse`, `CertificationTypeSkillResponse`, `RemoveCertificationTypeSkillResponse`, `ListCertificationTypeSkillsResponse`, `WorkProfileCertificationResponse`, `VerifyWorkProfileCertificationResponse`, `RevokeWorkProfileCertificationResponse`, `ExpireWorkProfileCertificationsResponse`, `ListWorkProfileCertificationsResponse`, `WorkProfileSkillGrantResponse`, `ListEffectiveWorkProfileSkillsResponse`, `BatchListEffectiveWorkProfileSkillsResponse`, `CheckWorkProfileHasSkillsResponse`.

## Функции

Имя функции открывает её реализацию в ветке `test`; структуры параметров и результатов описаны в конце README.

### func [NewHandler](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/handlers/handler.go#L70)

```go
func NewHandler(
    authHandler *AuthHandler,
    ticketHandler *TicketHandler,
    departmentHandler *DepartmentHandler,
    brigadeHandler *BrigadeHandler,
    profileHandler *ProfileHandler,
    locationHandler *LocationHandler,
    routingHandler *RoutingHandler,
    dispatchHandler *DispatchHandler,
    fileHandler *FileHandler,
    slaHandler *SLAHandler,
    notificationHandler *NotificationHandler,
    auditHandler *AuditHandler,
    analyticsHandler *AnalyticsHandler,
    reportHandler *ReportHandler,
    assetHandler *AssetHandler,
    authMiddleware *middleware.AuthMiddleware,
    rateLimiter *middleware.RedisRateLimiter,
) *Handler
```

Типы: [AnalyticsHandler](#type-analyticshandler), [AssetHandler](#type-assethandler), [AuditHandler](#type-audithandler), [AuthHandler](#type-authhandler), [AuthMiddleware](#type-authmiddleware), [BrigadeHandler](#type-brigadehandler), [DepartmentHandler](#type-departmenthandler), [DispatchHandler](#type-dispatchhandler), [FileHandler](#type-filehandler), [Handler](#type-handler), [LocationHandler](#type-locationhandler), [NotificationHandler](#type-notificationhandler), [ProfileHandler](#type-profilehandler), [RedisRateLimiter](#type-redisratelimiter), [ReportHandler](#type-reporthandler), [RoutingHandler](#type-routinghandler), [SLAHandler](#type-slahandler), [TicketHandler](#type-tickethandler).

Структуры: [AuthHandler](#type-authhandler), [TicketHandler](#type-tickethandler), [DepartmentHandler](#type-departmenthandler), [BrigadeHandler](#type-brigadehandler), [ProfileHandler](#type-profilehandler), [LocationHandler](#type-locationhandler), [RoutingHandler](#type-routinghandler), [DispatchHandler](#type-dispatchhandler), [FileHandler](#type-filehandler), [SLAHandler](#type-slahandler), [NotificationHandler](#type-notificationhandler), [AuditHandler](#type-audithandler), [AnalyticsHandler](#type-analyticshandler), [ReportHandler](#type-reporthandler), [AssetHandler](#type-assethandler), [AuthMiddleware](#type-authmiddleware), [RedisRateLimiter](#type-redisratelimiter), [Handler](#type-handler).

Принимает обработчики всех внутренних сервисов, `AuthMiddleware` и `RedisRateLimiter`, сохраняет их в общем `Handler`.

### func [handleGRPCError](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/handlers/handler.go#L15)

```go
func handleGRPCError(c *gin.Context, err error)
```

Преобразует `InvalidArgument` в 400, `Unauthenticated` в 401, `PermissionDenied` в 403, `NotFound` в 404, `AlreadyExists`/`Aborted`/`FailedPrecondition` в 409, `Canceled` в 408, `DeadlineExceeded` в 504, `Unavailable` в 503, остальные ошибки в 500. Обычные ошибки контекста также дают 408/504. Если Ticket сообщает о потере подтверждения `COMMIT`, Gateway возвращает 503 с кодом `COMMIT_OUTCOME_UNKNOWN`: это не доказательство отката. Для сверки нельзя создавать новый ключ идемпотентности.

### func [writeAPIError](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/handlers/handler.go#L46)

```go
func writeAPIError(c *gin.Context, statusCode int, code, message string)
```

Возвращает JSON с полями `code` и `error` и переданным HTTP-кодом.

### func [NewAuthMiddleware](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/auth.go#L27)

```go
func NewAuthMiddleware(publicKeyPath string, issuer string, audience string) (*AuthMiddleware, error)
```

Типы: [AuthMiddleware](#type-authmiddleware).

Структуры: [AuthMiddleware](#type-authmiddleware).

Читает открытый ключ, проверяет его пригодность и сохраняет ожидаемые `issuer` и `audience`.

### func [extractBearerToken](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/auth.go#L111)

```go
func extractBearerToken(header string) (string, error)
```

Требует заголовок вида `Bearer <token>`, обрезает пробелы и возвращает только токен.

### func [RequestID](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/request_id.go#L11)

```go
func RequestID() gin.HandlerFunc
```

Принимают корректный `X-Request-ID` либо создают новый, кладут его в HTTP- и Go-контекст и передают как метаданные gRPC.

### func [IdempotencyKey](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/idempotency.go#L11)

```go
func IdempotencyKey() gin.HandlerFunc
```

Проверяют и переносят ключ идемпотентности из HTTP-заголовка во внутренний вызов.

### func [RequestLogger](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/logger.go#L17)

```go
func RequestLogger() gin.HandlerFunc
```

Записывает метод, путь, код, длительность, адрес клиента и идентификатор запроса после завершения обработки.

### func [NewRedisRateLimiter](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/rate_limit.go#L55)

```go
func NewRedisRateLimiter(client redis.UniversalClient, prefix string, bypassLoadTests bool) *RedisRateLimiter
```

Типы: [RedisRateLimiter](#type-redisratelimiter).

Структуры: [RedisRateLimiter](#type-redisratelimiter).

Создает распределенный ограничитель на Redis, нормализует префикс и сохраняет настройку обхода для нагрузочных проверок.

### func [redisInt](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/rate_limit.go#L141)

```go
func redisInt(value any) (int64, error)
```

Подставляют безопасные значения правила и преобразуют числовой ответ Redis в `int64`.

### func (*Handler) [InitRouters](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/handlers/handler.go#L110)

```go
func (h *Handler) InitRouters() *gin.Engine
```

Типы: [Handler](#type-handler).

Создает `gin.Engine`, настраивает CORS из `CORS_ALLOWED_ORIGINS`, обработку `OPTIONS`, общие промежуточные обработчики, проверки `/health`, `/livez`, `/readyz`, публичные и защищенные группы маршрутов. На защищенные группы устанавливает JWT; WebSocket использует отдельную проверку токена.


### func (*AuthMiddleware) [Handle](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/auth.go#L45)

```go
func (m *AuthMiddleware) Handle() gin.HandlerFunc
```

Типы: [AuthMiddleware](#type-authmiddleware).

Извлекает Bearer-токен, проверяет JWT и помещает `user_id`, роли и остальные подтвержденные признаки в `gin.Context`. При любой ошибке завершает запрос с 401.


### func (*NotificationHandler) StreamAuth

Браузер получает одноразовый билет через `POST /notifications/ws-ticket` с обычным Bearer-заголовком. Билет живёт до 30 секунд и только для потока уведомлений своего владельца. При подключении к `/notifications/ws` браузер предлагает протоколы `acs.notifications.v1` и `ticket.<билет>`. Сервер погашает билет в Redis один раз и согласует только первый протокол. Повторное подключение запрашивает новый билет. Небраузерные клиенты могут передать обычный Bearer в заголовке Authorization; параметры в URL не поддерживаются.

При обновлении сначала разверните Gateway с поддержкой билетов, затем сразу Frontend и обновите открытые вкладки. Старый Frontend с новым Gateway получит 400, новый Frontend со старым Gateway получит 404 при запросе билета. На время перехода WebSocket может переподключаться; возвращать JWT в URL не нужно. Срок действия билета ограничивает момент подключения, а не длительность уже открытой подписки.

### func [New](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/requestid/requestid.go#L21)

```go
func New() string
```

Принимают корректный `X-Request-ID` либо создают новый, кладут его в HTTP- и Go-контекст и передают как метаданные gRPC.


### func [WithContext](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/requestid/requestid.go#L30)

```go
func WithContext(ctx context.Context, requestID string) context.Context
```

Принимают корректный `X-Request-ID` либо создают новый, кладут его в HTTP- и Go-контекст и передают как метаданные gRPC.


### func [FromContext](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/requestid/requestid.go#L39)

```go
func FromContext(ctx context.Context) (string, bool)
```

Принимают корректный `X-Request-ID` либо создают новый, кладут его в HTTP- и Go-контекст и передают как метаданные gRPC.


### func [UnaryClientInterceptor](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/requestid/requestid.go#L48)

```go
func UnaryClientInterceptor(
    ctx context.Context,
    method string,
    req interface{},
    reply interface{},
    cc *grpc.ClientConn,
    invoker grpc.UnaryInvoker,
    opts ...grpc.CallOption,
) error
```

Принимают корректный `X-Request-ID` либо создают новый, кладут его в HTTP- и Go-контекст и передают как метаданные gRPC.


### func [WithContext](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/idempotency/idempotency.go#L18)

```go
func WithContext(ctx context.Context, key string) context.Context
```

Проверяют и переносят ключ идемпотентности из HTTP-заголовка во внутренний вызов.


### func [FromContext](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/idempotency/idempotency.go#L27)

```go
func FromContext(ctx context.Context) (string, bool)
```

Проверяют и переносят ключ идемпотентности из HTTP-заголовка во внутренний вызов.


### func [UnaryClientInterceptor](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/idempotency/idempotency.go#L36)

```go
func UnaryClientInterceptor(
    ctx context.Context,
    method string,
    req interface{},
    reply interface{},
    cc *grpc.ClientConn,
    invoker grpc.UnaryInvoker,
    opts ...grpc.CallOption,
) error
```

Проверяют и переносят ключ идемпотентности из HTTP-заголовка во внутренний вызов.


### func (*RedisRateLimiter) [Middleware](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/rate_limit.go#L64)

```go
func (l *RedisRateLimiter) Middleware(config RateLimitConfig) gin.HandlerFunc
```

Типы: [RateLimitConfig](#type-ratelimitconfig), [RedisRateLimiter](#type-redisratelimiter).

Нормализует правило, вычисляет ключ клиента, вызывает `allow`, выставляет заголовки лимита и при превышении возвращает 429. Ошибка Redis обрабатывается согласно реализованной политике шлюза.


### func (*RedisRateLimiter) [allow](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/rate_limit.go#L97)

```go
func (l *RedisRateLimiter) allow(ctx context.Context, key string, config RateLimitConfig) (bool, int, time.Duration, error)
```

Типы: [RateLimitConfig](#type-ratelimitconfig), [RedisRateLimiter](#type-redisratelimiter).

Атомарно выполняет Lua-сценарий Redis, возвращая разрешение, оставшийся запас и время до восстановления.


### func (*RateLimitConfig) [normalize](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/middleware/rate_limit.go#L126)

```go
func (c *RateLimitConfig) normalize()
```

Типы: [RateLimitConfig](#type-ratelimitconfig).

Подставляют безопасные значения правила и преобразуют числовой ответ Redis в `int64`.


### func [UnaryClientInterceptor](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/retry/retry.go#L17)

```go
func UnaryClientInterceptor(
    ctx context.Context,
    method string,
    req interface{},
    reply interface{},
    cc *grpc.ClientConn,
    invoker grpc.UnaryInvoker,
    opts ...grpc.CallOption,
) error
```

Повторяет только безопасные читающие операции и изменяющие операции с ключом идемпотентности. Учитывает контекст, задержки и только временные коды gRPC.


### func [shouldRetry](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/retry/retry.go#L52)

```go
func shouldRetry(ctx context.Context, method string) bool
```

Определяют допустимость повтора по методу, наличию ключа и коду ошибки.


### func [isReadOnlyMethod](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/retry/retry.go#L61)

```go
func isReadOnlyMethod(method string) bool
```

Определяют допустимость повтора по методу, наличию ключа и коду ошибки.


### func [isIdempotentMutation](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/retry/retry.go#L69)

```go
func isIdempotentMutation(method string) bool
```

Определяют допустимость повтора по методу, наличию ключа и коду ошибки.


### func [isRetryable](https://github.com/FIZZI-77/automatic_system/blob/test/API_Gateway/src/core/retry/retry.go#L94)

```go
func isRetryable(err error) bool
```

Определяют допустимость повтора по методу, наличию ключа и коду ошибки.


## Группы обработчиков

### Обработчики авторизации

`NewAuthHandler` сохраняет клиент. `Register`, `Login`, `Refresh`, `VerifyEmail`, `RequestPasswordReset` и `ResetPassword` разбирают публичные запросы. `Logout`, `LogoutAll`, `GetUserAuthInfo`, `ChangePassword`, `SendVerificationEmail` используют подтвержденного пользователя. `GetJWKS` отдает набор открытых ключей. Каждый метод создает gRPC-запрос и передает ошибку в `handleGRPCError`.

### Обработчики заявок и отчетов

`NewTicketHandler` сохраняет клиентов заявок и бригад. `CreateTicket`, `GetTicket`, `ListTicket`, `UpdateTicket`, `ChangeTicketStatus`, `AssignBrigade`, `CancelTicket`, `CompleteTicket`, `GetTicketStatusHistory` обслуживают жизненный цикл заявки. `CreateRequest`, `AttachRequest`, `DetachRequest` и `ListIncidentRequests` находятся в этом же общем handler: последний агрегирует все страницы состава и возвращает диспетчеру прогресс и число участвующих департаментов. `CreateWorkReport` и `ListWorkReports` при роли работника сначала определяют его активную бригаду. Методы категорий вызывают одноименные операции Ticket Service. `bindJSON`, `buildListTicketsRequest`, `buildUpdateTicketRequest` и преобразователи формируют строгий запрос.

### Обработчики бригад

`NewBrigadeHandler` сохраняет клиент. Методы от `CreateBrigade` до `CheckBrigadeCanHandleTicket` один к одному соответствуют операциям README `Brigade_Service`. `brigadeRequestContext` и `gatewayActorContext` добавляют подтвержденного исполнителя, `brigadeResponse` переводит ответ, а функции `ToProto*`/`FromProto*` преобразуют перечисления, сущности, списки, расписание и историю без бизнес-решений.

### Обработчики профилей

`NewProfileHandler` сохраняет клиент. Методы личных и рабочих профилей, сертификатов и навыков соответствуют README `Profile_Service`. `profileRequestContext` добавляет исполнителя, `profileResponse` возвращает JSON, а преобразователи `ToProto*`/`FromProto*` сохраняют необязательные поля, времена, перечисления и вложенные списки.

### Обработчики маршрутизации и назначения

`RoutingHandler.BuildRoute`, `BuildMatrix`, `RankCandidates`, `CreateRoute`, `GetRoute`, `RecalculateRoute`, `SetRouteStatus`, `ListRoutes` преобразуют координаты и параметры и вызывают Routing Service. `DispatchHandler.Preview`, `Reserve`, `Confirm`, `Auto`, `Get`, `List`, `Cancel` обслуживают подбор и подтверждение бригады. Контекстные функции передают исполнителя и идентификатор запроса.

### Обработчики местоположения и объектов

`LocationHandler` записывает позицию, читает текущее положение и историю, ищет бригады рядом и управляет геозонами. `AssetHandler` создает, ищет, разрешает по координате, изменяет объекты, регистрирует происшествия, ремонты, осмотры, планы и прогнозы. Вспомогательные функции преобразуют координаты, время и перечисления.

### Обработчики файлов, SLA, уведомлений, аудита и аналитики

`FileHandler` управляет загрузкой, подтверждением, связями, ссылками и удалением. `SLAHandler` управляет правилами и состоянием сроков заявок. `NotificationHandler` обслуживает уведомления, настройки, устройства, шаблоны, доставки и WebSocket. `AuditHandler` читает журнал. `AnalyticsHandler` вызывает все аналитические срезы и преобразует общий фильтр. `ReportHandler` создает, читает, отменяет, повторяет и скачивает формируемые отчеты.

## Структура БД

`API Gateway` не содержит SQL-миграций и не подключается к собственной базе данных. Redis используется только для распределенного ограничения частоты, а предметные и идемпотентные записи принадлежат внутренним сервисам.

## Структуры параметров и результатов

### type AnalyticsHandler

```go
type AnalyticsHandler struct {
	client analyticsv1.AnalyticsServiceClient
}
```

### type AssetHandler

```go
type AssetHandler struct {
	c assetv1.AssetServiceClient
}
```

### type AuditHandler

```go
type AuditHandler struct {
	client auditv1.AuditServiceClient
}
```

### type AuthHandler

```go
type AuthHandler struct {
	authClient v1.AuthServiceClient
}
```

### type AuthMiddleware

```go
type AuthMiddleware struct {
	publicKey *rsa.PublicKey
	issuer    string
	audience  string
}
```

### type BrigadeHandler

```go
type BrigadeHandler struct {
	brigadeClient brigadev1.BrigadeServiceClient
}
```

### type DepartmentHandler

```go
type DepartmentHandler struct {
	departmentClient departmentv1.DepartmentServiceClient
}
```

### type DispatchHandler

```go
type DispatchHandler struct {
	client dispatchv1.DispatchServiceClient
}
```

### type FileHandler

```go
type FileHandler struct{ client filev1.FileServiceClient }
```

### type Handler

```go
type Handler struct {
	authHandler         *AuthHandler
	ticketHandler       *TicketHandler
	departmentHandler   *DepartmentHandler
	brigadeHandler      *BrigadeHandler
	profileHandler      *ProfileHandler
	locationHandler     *LocationHandler
	routingHandler      *RoutingHandler
	dispatchHandler     *DispatchHandler
	fileHandler         *FileHandler
	slaHandler          *SLAHandler
	notificationHandler *NotificationHandler
	auditHandler        *AuditHandler
	analyticsHandler    *AnalyticsHandler
	reportHandler       *ReportHandler
	assetHandler        *AssetHandler
	authMiddleware      *middleware.AuthMiddleware
	rateLimiter         *middleware.RedisRateLimiter
}
```

### type LocationHandler

```go
type LocationHandler struct {
	client locationv1.LocationServiceClient
}
```

### type NotificationHandler

```go
type NotificationHandler struct {
	client   notificationv1.NotificationServiceClient
	redis    *redis.Client
	prefix   string
	upgrader websocket.Upgrader
}
```

### type ProfileHandler

```go
type ProfileHandler struct {
	profileClient profilev1.ProfileServiceClient
}
```

### type RateLimitConfig

```go
type RateLimitConfig struct {
	Name     string
	Limit    int
	Burst    int
	Window   time.Duration
	KeyFunc  func(*gin.Context) string
	SkipFunc func(*gin.Context) bool
}
```

### type RedisRateLimiter

```go
type RedisRateLimiter struct {
	client          redis.UniversalClient
	script          *redis.Script
	prefix          string
	bypassLoadTests bool
}
```

### type ReportHandler

```go
type ReportHandler struct {
	client        reportv1.ReportServiceClient
	tickets       ticketv1.TicketServiceClient
	brigades      brigadev1.BrigadeServiceClient
	profiles      profilev1.ProfileServiceClient
	internalURL   string
	internalToken string
	httpClient    *http.Client
}
```

### type RoutingHandler

```go
type RoutingHandler struct {
	client routingv1.RoutingServiceClient
}
```

### type SLAHandler

```go
type SLAHandler struct {
	client slav1.SLAServiceClient
}
```

### type TicketHandler

```go
type TicketHandler struct {
	ticketClient  ticketv1.TicketServiceClient
	brigadeClient brigadev1.BrigadeServiceClient
}
```
## HTTP API внешних интеграций

Все операции управления требуют JWT; роль `admin` проверяется Ticket Service.
Методы реализованы в общем `TicketHandler`, `src/core/handlers/ticket.go`.

| POST-маршрут | JSON-вход | Успешный ответ |
|---|---|---|
| `/tickets/integrations/register` | `name`, `client_id`, необязательный `allowed_department_id` | 201, `integration`, `secret` |
| `/tickets/integrations/list` | `limit` (по умолчанию 50, 1–100), `offset` (по умолчанию 0) | 200, `integrations`, `total` |
| `/tickets/integrations/set-active` | `integration_id`, обязательное `is_active` (также `false`) | 200, `integration` |
| `/tickets/integrations/rotate-secret` | `integration_id` | 200, `integration`, новый `secret` |
| `/integrations/tickets/requests` | `client_id`, `secret`, `external_id` и поля обращения | 201, `request`, `incident`, `duplicate_matched` |

Внешний маршрут не требует JWT: Ticket Service проверяет собственные credentials,
активность интеграции и ограничение департамента. Внутри одного департамента
повтор пары интеграция/`external_id` возвращает уже созданное обращение.
Новый секрет показывается только при регистрации или ротации; старый секрет
после замены хеша не проходит проверку. Ротация не включает отключенную интеграцию.

Оба ingress-манифеста `k8s/mesh/ingress/routes.yaml` и `routes-public.yaml`
направляют префикс `/integrations` в Gateway. Это необходимо для внешнего API
через общий вход frontend/Funnel; наличие правила не подтверждает его rollout.

Актуальный OpenAPI и ограничения кластерных проверок описаны в
[E2E coverage](e2e/COVERAGE.md).

## Контракты пользовательских сценариев

Акт принимается через `POST /reports/completion/create` (202). Оба варианта ключа повтора (`X-Idempotency-Key` и `Idempotency-Key`) нормализуются и передаются в команду Ticket. Читайте выданный относительный `Location` с тем же Bearer-токеном: ответ `reports` содержит только запрошенный акт; отсутствующий акт возвращает 404. Статус PDF (`work_report.completion_status`) не равен статусу выполнения самой заявки. Диспетчер читает заявку и оформляет акт в одном и том же рабочем ведомстве.

В `GET /tickets/get` у обращения `REPORT` может быть `ticket.work_status`, независимый от `ticket.status`. Не используйте его для изменения чужой заявки. Для планового осмотра `POST /assets/inspections` передайте `plan_id` и фактический `inspected_at` (при повторе не менять); без плана осмотр остаётся внеплановым. В `POST /routing/recalculate` необязательный `completed_waypoints` отсчитывает пройденные остановки от исходного маршрута; `0` и отсутствие различаются.
