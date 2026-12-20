package repository

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"location/models"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	defaultCurrentLocationTTL = 24 * time.Hour
	defaultStaleAfter         = 15 * time.Second
	defaultOfflineAfter       = 60 * time.Second

	brigadeGeoKey     = "locations:brigades:geo"
	signalLastSeenKey = "locations:signal:last_seen"
	signalEventsKey   = "locations:events"
)

// saveCurrentLua атомарно сравнивает счётчик устройства и время измерения бригады.
//
//go:embed save_current.lua
var saveCurrentLua string

var saveCurrentLocationScript = redis.NewScript(saveCurrentLua)

var updateSignalStatusScript = redis.NewScript(`
local received_at = redis.call("HGET", KEYS[1], "received_at_unix_ms")
if not received_at then
    redis.call("ZREM", KEYS[2], ARGV[1])
    redis.call("ZREM", KEYS[3], ARGV[1])
    return {0, "", ""}
end

local current_status = redis.call("HGET", KEYS[1], "signal_status") or "ONLINE"
local new_status = current_status
if tonumber(received_at) <= tonumber(ARGV[3]) then
    new_status = "OFFLINE"
elseif tonumber(received_at) <= tonumber(ARGV[2]) then
    new_status = "STALE"
end

if new_status == "OFFLINE" then
    redis.call("ZREM", KEYS[2], ARGV[1])
    redis.call("ZREM", KEYS[3], ARGV[1])
end
if new_status == current_status then
    return {0, current_status, new_status}
end

redis.call("HSET", KEYS[1], "signal_status", new_status)
if new_status == "OFFLINE" then
    redis.call("XADD", KEYS[4], "MAXLEN", "~", 100000, "*",
        "event_type", "BrigadeSignalLost",
        "event_version", "1",
        "brigade_id", ARGV[1],
        "simulated", redis.call("HGET", KEYS[1], "simulated") or "",
        "from_status", current_status,
        "to_status", new_status,
        "occurred_at", ARGV[4])
end
return {1, current_status, new_status}
`)

type CurrentLocationRepoConfig struct {
	CurrentLocationTTL time.Duration
	StaleAfter         time.Duration
	OfflineAfter       time.Duration
}

type CurrentLocationRepoStruct struct {
	rdb redis.UniversalClient
	cfg CurrentLocationRepoConfig
	now func() time.Time
}

// NewCurrentLocationRepo создаёт Redis-хранилище позиций с TTL 24 часа,
// порогом устаревания 15 секунд и отключения 60 секунд.
func NewCurrentLocationRepo(rdb redis.UniversalClient) *CurrentLocationRepoStruct {
	return NewCurrentLocationRepoWithConfig(rdb, CurrentLocationRepoConfig{})
}

// NewCurrentLocationRepoWithConfig создаёт хранилище с настройками свежести.
// Подставляет стандартные TTL и StaleAfter для неположительных значений,
// обеспечивает OfflineAfter > StaleAfter и TTL > OfflineAfter.
func NewCurrentLocationRepoWithConfig(
	rdb redis.UniversalClient,
	cfg CurrentLocationRepoConfig,
) *CurrentLocationRepoStruct {

	if cfg.CurrentLocationTTL <= 0 {
		cfg.CurrentLocationTTL = defaultCurrentLocationTTL
	}

	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = defaultStaleAfter
	}

	if cfg.OfflineAfter <= cfg.StaleAfter {
		cfg.OfflineAfter = max(defaultOfflineAfter, 4*cfg.StaleAfter)
	}

	if cfg.CurrentLocationTTL <= cfg.OfflineAfter {
		cfg.CurrentLocationTTL = 2 * cfg.OfflineAfter
	}

	return &CurrentLocationRepoStruct{rdb: rdb, cfg: cfg, now: time.Now}
}

// SaveCurrentLocation хранит курсор отдельно для каждого устройства. Более старое
// измерение с новым sequence принято в историю, но не заменяет точку бригады.
func (c *CurrentLocationRepoStruct) SaveCurrentLocation(
	ctx context.Context,
	in *models.RecordPositionInput,
) (*models.CurrentLocation, error) {

	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("repository: SaveCurrentLocation: %w: %v", models.ErrValidation, err)
	}

	if c.rdb == nil {
		return nil, fmt.Errorf(
			"repository: SaveCurrentLocation: %w",
			models.ErrDependencyUnavailable,
		)
	}

	receivedAt := c.now().UTC()
	recordedAt := in.OccurredAt.UTC()
	if recordedAt.After(receivedAt.Add(c.cfg.StaleAfter)) {
		return nil, fmt.Errorf("repository: device clock exceeds allowed skew: %w", models.ErrValidation)
	}

	staleAfter := freshnessBase(recordedAt, receivedAt).Add(c.cfg.StaleAfter)
	altitude := ""

	if in.AltitudeMeters != nil {
		altitude = strconv.FormatFloat(*in.AltitudeMeters, 'g', -1, 64)
	}

	keys := []string{
		brigadeLocationKey(in.BrigadeID),
		deviceBrigadeKey(in.DeviceID),
		vehicleBrigadeKey(in.VehicleID),
		brigadeGeoKey,
		signalLastSeenKey,
		signalEventsKey,
		deviceBrigadeKey(in.DeviceID) + ":cursor",
	}
	result, err := saveCurrentLocationScript.Run(
		ctx,
		c.rdb,
		keys,
		in.EventID.String(),
		strings.TrimSpace(in.DeviceID),
		in.VehicleID.String(),
		in.BrigadeID.String(),
		strconv.FormatUint(in.Sequence, 10),
		in.Latitude,
		in.Longitude,
		in.SpeedKMH,
		in.Heading,
		in.AccuracyMeters,
		altitude,
		strconv.FormatBool(in.Simulated),
		recordedAt.Format(time.RFC3339Nano),
		receivedAt.Format(time.RFC3339Nano),
		receivedAt.UnixMilli(),
		string(models.SignalStatusOnline),
		staleAfter.Format(time.RFC3339Nano),
		int64(c.cfg.CurrentLocationTTL/time.Second),
		in.EventVersion,
	).Slice()

	if err != nil {
		return nil, fmt.Errorf("repository: SaveCurrentLocation: redis script: %w", err)
	}

	if len(result) != 2 || toInt64(result[0]) == 0 {
		return nil, models.ErrOutOfOrderPosition
	}

	duplicate := toInt64(result[0]) == 2
	if duplicate {
		originalReceipt, parseErr := time.Parse(time.RFC3339Nano, toString(result[1]))
		if parseErr != nil {
			return nil, fmt.Errorf("repository: decode duplicate receipt: %w", parseErr)
		}

		receivedAt = originalReceipt
		staleAfter = freshnessBase(recordedAt, receivedAt).Add(c.cfg.StaleAfter)
	}

	positionID := uuid.Nil
	if !duplicate {
		positionID = uuid.New()
	}

	return &models.CurrentLocation{
		Position: &models.Position{
			ID:             positionID,
			EventID:        in.EventID,
			DeviceID:       strings.TrimSpace(in.DeviceID),
			VehicleID:      in.VehicleID,
			BrigadeID:      in.BrigadeID,
			Sequence:       in.Sequence,
			Latitude:       in.Latitude,
			Longitude:      in.Longitude,
			SpeedKMH:       in.SpeedKMH,
			Heading:        in.Heading,
			AccuracyMeters: in.AccuracyMeters,
			AltitudeMeters: in.AltitudeMeters,
			Simulated:      in.Simulated,
			RecordedAt:     recordedAt,
			ReceivedAt:     receivedAt,
		},
		SignalStatus: c.positionStatus(recordedAt, receivedAt),
		Duplicate:    duplicate,
		StaleAfter:   staleAfter,
	}, nil
}

// GetCurrentLocation находит бригаду по субъекту и читает её последнюю позицию,
// пересчитывая состояние сигнала на момент чтения. Отсутствие даёт ErrNotFound,
// незаданный Redis-клиент — ErrDependencyUnavailable.
func (c *CurrentLocationRepoStruct) GetCurrentLocation(
	ctx context.Context,
	in *models.GetCurrentLocationInput,
) (*models.GetCurrentLocationResult, error) {

	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("repository: GetCurrentLocation: %w: %v", models.ErrValidation, err)
	}

	if c.rdb == nil {
		return nil, fmt.Errorf(
			"repository: GetCurrentLocation: %w",
			models.ErrDependencyUnavailable,
		)
	}

	brigadeID, err := c.resolveBrigadeID(ctx, in)

	if err != nil {
		return nil, fmt.Errorf("repository: GetCurrentLocation: %w", err)
	}

	location, err := c.getByBrigadeID(ctx, brigadeID)

	if err != nil {
		return nil, fmt.Errorf("repository: GetCurrentLocation: %w", err)
	}

	if !matchesSubject(location.Position, in) {
		return nil, models.ErrNotFound
	}

	return &models.GetCurrentLocationResult{Location: location}, nil
}

// GetCurrentLocations читает уникальные ID бригад одним Redis pipeline.
// Возвращает карту позиций и Missing для отсутствующих либо, без AllowStale,
// не имеющих статус ONLINE. Ошибка декодирования прерывает весь запрос.
func (c *CurrentLocationRepoStruct) GetCurrentLocations(
	ctx context.Context,
	in *models.GetCurrentLocationsInput,
) (*models.GetCurrentLocationsResult, error) {

	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("repository: GetCurrentLocations: %w: %v", models.ErrValidation, err)
	}

	if c.rdb == nil {
		return nil, fmt.Errorf(
			"repository: GetCurrentLocations: %w",
			models.ErrDependencyUnavailable,
		)
	}

	unique := make([]uuid.UUID, 0, len(in.BrigadeIDs))
	seen := make(map[uuid.UUID]struct{}, len(in.BrigadeIDs))
	for _, brigadeID := range in.BrigadeIDs {

		if _, exists := seen[brigadeID]; !exists {
			seen[brigadeID] = struct{}{}
			unique = append(unique, brigadeID)
		}

	}

	pipe := c.rdb.Pipeline()
	commands := make(map[uuid.UUID]*redis.MapStringStringCmd, len(unique))
	for _, brigadeID := range unique {
		commands[brigadeID] = pipe.HGetAll(ctx, brigadeLocationKey(brigadeID))
	}
	_, err := pipe.Exec(ctx)

	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("repository: GetCurrentLocations: pipeline: %w", err)
	}

	result := &models.GetCurrentLocationsResult{
		Locations: make(map[uuid.UUID]*models.CurrentLocation, len(unique)),
	}
	for _, brigadeID := range unique {
		values, cmdErr := commands[brigadeID].Result()

		if cmdErr != nil || len(values) == 0 {
			result.Missing = append(result.Missing, brigadeID)
			continue
		}

		location, parseErr := c.decodeCurrentLocation(values)

		if parseErr != nil {
			return nil, fmt.Errorf(
				"repository: GetCurrentLocations: brigade %s: %w",
				brigadeID,
				parseErr,
			)
		}

		if !in.AllowStale && location.SignalStatus != models.SignalStatusOnline {
			result.Missing = append(result.Missing, brigadeID)
			continue
		}

		result.Locations[brigadeID] = location
	}
	return result, nil
}

// FindNearbyBrigades ищет позиции в Redis GEO в радиусе в метрах по расстоянию,
// применяет фильтр ID и, при OnlyFresh, возраст измерения, а не время приёма. Нулевой лимит заменяет
// на DefaultLimit, неположительное окно свежести — на StaleAfter из настроек.
func (c *CurrentLocationRepoStruct) FindNearbyBrigades(
	ctx context.Context,
	in *models.FindNearbyBrigadesInput,
) (*models.FindNearbyBrigadesResult, error) {

	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("repository: FindNearbyBrigades: %w: %v", models.ErrValidation, err)
	}

	if c.rdb == nil {
		return nil, fmt.Errorf(
			"repository: FindNearbyBrigades: %w",
			models.ErrDependencyUnavailable,
		)
	}

	limit := int(in.Limit)

	if limit <= 0 {
		limit = int(models.DefaultLimit)
	}

	query := &redis.GeoSearchLocationQuery{
		GeoSearchQuery: redis.GeoSearchQuery{
			Longitude:  in.Longitude,
			Latitude:   in.Latitude,
			Radius:     in.RadiusMeters,
			RadiusUnit: "m",
			Sort:       "ASC",
		},
		WithCoord: true,
		WithDist:  true,
	}

	if len(in.BrigadeIDs) == 0 && !in.OnlyFresh {
		query.Count = limit
	}

	geoLocations, err := c.rdb.GeoSearchLocation(ctx, brigadeGeoKey, query).Result()

	if err != nil {
		return nil, fmt.Errorf("repository: FindNearbyBrigades: geo search: %w", err)
	}

	allowed := make(map[uuid.UUID]struct{}, len(in.BrigadeIDs))
	for _, brigadeID := range in.BrigadeIDs {
		allowed[brigadeID] = struct{}{}
	}
	candidateIDs := make([]uuid.UUID, 0, len(geoLocations))
	distances := make(map[uuid.UUID]float64, len(geoLocations))
	for _, item := range geoLocations {
		brigadeID, parseErr := uuid.Parse(item.Name)

		if parseErr != nil {
			continue
		}

		if len(allowed) > 0 {

			if _, ok := allowed[brigadeID]; !ok {
				continue
			}

		}

		candidateIDs = append(candidateIDs, brigadeID)
		distances[brigadeID] = item.Dist
	}

	if len(candidateIDs) == 0 {
		return &models.FindNearbyBrigadesResult{Brigades: []*models.NearbyBrigade{}}, nil
	}

	locations, err := c.GetCurrentLocations(
		ctx,
		&models.GetCurrentLocationsInput{BrigadeIDs: candidateIDs, AllowStale: true},
	)

	if err != nil {
		return nil, fmt.Errorf("repository: FindNearbyBrigades: load locations: %w", err)
	}

	freshnessWindow := in.FreshnessWindow

	if freshnessWindow <= 0 {
		freshnessWindow = c.cfg.StaleAfter
	}

	result := &models.FindNearbyBrigadesResult{
		Brigades: make([]*models.NearbyBrigade, 0, min(limit, len(candidateIDs))),
	}
	now := c.now()
	for _, brigadeID := range candidateIDs {
		location, ok := locations.Locations[brigadeID]

		if !ok {
			continue
		}

		if in.OnlyFresh {
			age := now.Sub(freshnessBase(location.Position.RecordedAt, location.Position.ReceivedAt))
			if location.SignalStatus == models.SignalStatusOffline || age >= freshnessWindow {
				continue
			}
		}

		result.Brigades = append(
			result.Brigades,
			&models.NearbyBrigade{
				BrigadeID:      brigadeID,
				Location:       location,
				DistanceMeters: distances[brigadeID],
			},
		)

		if len(result.Brigades) == limit {
			break
		}

	}
	return result, nil
}

// DetectLostSignals обрабатывает до Limit бригад с последним сигналом не позднее
// StaleBefore, атомарно переводя их в STALE или OFFLINE. OFFLINE и истёкшие записи
// удаляет из индексов; для нового OFFLINE пишет BrigadeSignalLost в Redis Stream.
// Возвращает только фактические изменения, нулевой лимит заменяет на DefaultLimit.
func (c *CurrentLocationRepoStruct) DetectLostSignals(
	ctx context.Context,
	in *models.DetectLostSignalsInput,
) (*models.DetectLostSignalsResult, error) {

	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("repository: DetectLostSignals: %w: %v", models.ErrValidation, err)
	}

	if c.rdb == nil {
		return nil, fmt.Errorf("repository: DetectLostSignals: %w", models.ErrDependencyUnavailable)
	}

	limit := int64(in.Limit)

	if limit <= 0 {
		limit = int64(models.DefaultLimit)
	}

	brigadeIDs, err := c.rdb.ZRangeByScore(ctx, signalLastSeenKey, &redis.ZRangeBy{
		Min: "-inf", Max: strconv.FormatInt(in.StaleBefore.UnixMilli(), 10), Offset: 0, Count: limit,
	}).Result()

	if err != nil {
		return nil, fmt.Errorf("repository: DetectLostSignals: find candidates: %w", err)
	}

	result := &models.DetectLostSignalsResult{
		Changes: make([]*models.SignalChange, 0, len(brigadeIDs)),
	}
	changedAt := c.now().UTC()
	for _, rawID := range brigadeIDs {
		brigadeID, parseErr := uuid.Parse(rawID)

		if parseErr != nil {
			_ = c.rdb.ZRem(ctx, signalLastSeenKey, rawID).Err()
			continue
		}

		value, scriptErr := updateSignalStatusScript.Run(
			ctx,
			c.rdb,
			[]string{
				brigadeLocationKey(brigadeID),
				signalLastSeenKey,
				brigadeGeoKey,
				signalEventsKey,
			},
			rawID,
			in.StaleBefore.UnixMilli(),
			in.OfflineBefore.UnixMilli(),
			changedAt.Format(time.RFC3339Nano),
		).Result()

		if scriptErr != nil {
			return nil, fmt.Errorf(
				"repository: DetectLostSignals: brigade %s: %w",
				brigadeID,
				scriptErr,
			)
		}

		parts, ok := value.([]interface{})

		if !ok || len(parts) != 3 || toInt64(parts[0]) != 1 {
			continue
		}

		result.Changes = append(result.Changes, &models.SignalChange{
			BrigadeID: brigadeID,
			From:      models.SignalStatus(toString(parts[1])),
			To:        models.SignalStatus(toString(parts[2])),
			ChangedAt: changedAt,
		})
	}
	return result, nil
}

// resolveBrigadeID разбирает прямой ID бригады либо читает Redis-привязку автомобиля
// или устройства. Неверный входной UUID даёт ErrValidation, отсутствующая привязка — ErrNotFound.
func (c *CurrentLocationRepoStruct) resolveBrigadeID(
	ctx context.Context,
	in *models.GetCurrentLocationInput,
) (uuid.UUID, error) {

	if in.SubjectType == models.SubjectTypeBrigade {
		brigadeID, err := uuid.Parse(strings.TrimSpace(in.SubjectID))

		if err != nil {
			return uuid.Nil, fmt.Errorf("invalid brigade id: %w", models.ErrValidation)
		}

		return brigadeID, nil
	}

	key := deviceBrigadeKey(in.SubjectID)

	if in.SubjectType == models.SubjectTypeVehicle {
		vehicleID, err := uuid.Parse(strings.TrimSpace(in.SubjectID))

		if err != nil {
			return uuid.Nil, fmt.Errorf("invalid vehicle id: %w", models.ErrValidation)
		}

		key = vehicleBrigadeKey(vehicleID)
	}

	value, err := c.rdb.Get(ctx, key).Result()

	if errors.Is(err, redis.Nil) {
		return uuid.Nil, models.ErrNotFound
	}

	if err != nil {
		return uuid.Nil, err
	}

	brigadeID, err := uuid.Parse(value)

	if err != nil {
		return uuid.Nil, fmt.Errorf("corrupt brigade mapping: %w", err)
	}

	return brigadeID, nil
}

// getByBrigadeID читает Redis-хеш позиции бригады и декодирует его.
// Пустой или истёкший хеш возвращает как ErrNotFound.
func (c *CurrentLocationRepoStruct) getByBrigadeID(
	ctx context.Context,
	brigadeID uuid.UUID,
) (*models.CurrentLocation, error) {
	values, err := c.rdb.HGetAll(ctx, brigadeLocationKey(brigadeID)).Result()

	if err != nil {
		return nil, err
	}

	if len(values) == 0 {
		return nil, models.ErrNotFound
	}

	return c.decodeCurrentLocation(values)
}

// decodeCurrentLocation восстанавливает позицию из Redis-полей и пересчитывает
// STALE/OFFLINE по текущему времени, не меняя Redis. Некорректное поле даёт ошибку;
// ID строки истории не восстанавливается и остаётся нулевым.
func (c *CurrentLocationRepoStruct) decodeCurrentLocation(
	values map[string]string,
) (*models.CurrentLocation, error) {
	eventID, err := uuid.Parse(values["event_id"])

	if err != nil {
		return nil, fmt.Errorf("decode event_id: %w", err)
	}

	vehicleID, err := uuid.Parse(values["vehicle_id"])

	if err != nil {
		return nil, fmt.Errorf("decode vehicle_id: %w", err)
	}

	brigadeID, err := uuid.Parse(values["brigade_id"])

	if err != nil {
		return nil, fmt.Errorf("decode brigade_id: %w", err)
	}

	sequence, err := strconv.ParseUint(values["sequence"], 10, 64)

	if err != nil {
		return nil, fmt.Errorf("decode sequence: %w", err)
	}

	latitude, err := parseFloatField(values, "latitude")

	if err != nil {
		return nil, err
	}

	longitude, err := parseFloatField(values, "longitude")

	if err != nil {
		return nil, err
	}

	speed, err := parseFloatField(values, "speed_kmh")

	if err != nil {
		return nil, err
	}

	heading, err := parseFloatField(values, "heading")

	if err != nil {
		return nil, err
	}

	accuracy, err := parseFloatField(values, "accuracy_meters")

	if err != nil {
		return nil, err
	}

	recordedAt, err := time.Parse(time.RFC3339Nano, values["recorded_at"])

	if err != nil {
		return nil, fmt.Errorf("decode recorded_at: %w", err)
	}

	receivedAt, err := time.Parse(time.RFC3339Nano, values["received_at"])

	if err != nil {
		return nil, fmt.Errorf("decode received_at: %w", err)
	}

	staleAfter := freshnessBase(recordedAt, receivedAt).Add(c.cfg.StaleAfter)

	simulated, err := strconv.ParseBool(values["simulated"])

	if err != nil {
		return nil, fmt.Errorf("decode simulated: %w", err)
	}

	var altitude *float64

	if raw := values["altitude_meters"]; raw != "" {
		value, parseErr := strconv.ParseFloat(raw, 64)

		if parseErr != nil {
			return nil, fmt.Errorf("decode altitude_meters: %w", parseErr)
		}

		altitude = &value
	}

	status := models.SignalStatus(values["signal_status"])

	if status != models.SignalStatusOnline && status != models.SignalStatusStale &&
		status != models.SignalStatusOffline {
		return nil, fmt.Errorf("decode signal_status: invalid value %q", status)
	}

	// Явно отмеченный watchdog разрыв связи нельзя отменить чтением старой точки.
	calculated := c.positionStatus(recordedAt, receivedAt)
	if status == models.SignalStatusOnline || calculated == models.SignalStatusOffline {
		status = calculated
	}

	return &models.CurrentLocation{
		Position: &models.Position{
			EventID:        eventID,
			DeviceID:       values["device_id"],
			VehicleID:      vehicleID,
			BrigadeID:      brigadeID,
			Sequence:       sequence,
			Latitude:       latitude,
			Longitude:      longitude,
			SpeedKMH:       speed,
			Heading:        heading,
			AccuracyMeters: accuracy,
			AltitudeMeters: altitude,
			Simulated:      simulated,
			RecordedAt:     recordedAt,
			ReceivedAt:     receivedAt,
		},
		SignalStatus: status, StaleAfter: staleAfter,
	}, nil
}

// freshnessBase не даёт часам трекера продлить свежесть после фактического получения.
func freshnessBase(recordedAt, receivedAt time.Time) time.Time {
	if recordedAt.Before(receivedAt) {
		return recordedAt
	}

	return receivedAt
}

// positionStatus различает отсутствие связи и доставку старого измерения.
func (c *CurrentLocationRepoStruct) positionStatus(recordedAt, receivedAt time.Time) models.SignalStatus {
	now := c.now()
	if now.Sub(receivedAt) >= c.cfg.OfflineAfter {
		return models.SignalStatusOffline
	}

	if now.Sub(freshnessBase(recordedAt, receivedAt)) >= c.cfg.StaleAfter {
		return models.SignalStatusStale
	}

	return models.SignalStatusOnline
}

// matchesSubject проверяет обратную привязку: устаревший индекс нельзя выдать за другую машину.
func matchesSubject(position *models.Position, in *models.GetCurrentLocationInput) bool {
	switch in.SubjectType {
	case models.SubjectTypeDevice:
		return position.DeviceID == strings.TrimSpace(in.SubjectID)
	case models.SubjectTypeVehicle:
		id, err := uuid.Parse(strings.TrimSpace(in.SubjectID))
		return err == nil && id == position.VehicleID
	default:
		return true
	}
}

// brigadeLocationKey формирует Redis-ключ хеша текущей позиции бригады.
func brigadeLocationKey(
	brigadeID uuid.UUID,
) string {
	return "location:brigade:" + brigadeID.String()
}

// deviceBrigadeKey формирует Redis-ключ привязки устройства, удаляя крайние пробелы ID.
func deviceBrigadeKey(deviceID string) string {
	return "location:device:" + strings.TrimSpace(deviceID) + ":brigade"
}

// vehicleBrigadeKey формирует Redis-ключ привязки автомобиля к бригаде.
func vehicleBrigadeKey(vehicleID uuid.UUID) string {
	return "location:vehicle:" + vehicleID.String() + ":brigade"
}

// parseFloatField разбирает поле Redis-карты как float64, добавляя имя поля к ошибке.
func parseFloatField(values map[string]string, field string) (float64, error) {
	value, err := strconv.ParseFloat(values[field], 64)

	if err != nil {
		return 0, fmt.Errorf("decode %s: %w", field, err)
	}

	return value, nil
}

// toInt64 принимает int64 или десятичную строку; для других типов возвращает ноль.
// Ошибку разбора строки игнорирует, возвращая результат strconv.ParseInt.
func toInt64(value interface{}) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case string:
		parsed, _ := strconv.ParseInt(typed, 10, 64)
		return parsed
	default:
		return 0
	}
}

// toString возвращает строку как есть, преобразует []byte в строку,
// а остальные значения форматирует через fmt.Sprint.
func toString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return fmt.Sprint(value)
	}
}
