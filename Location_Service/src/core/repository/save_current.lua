-- Порядок sequence гарантирован устройством, а не всеми машинами бригады.
-- Сравнение десятичных строк сохраняет точность BIGINT за пределами Lua double.
local position, device = KEYS[1], KEYS[7]
local previous = redis.call("HMGET", device, "sequence", "event_id", "signature", "received_at")
local previous_device = redis.call("HGET", position, "device_id")
if not previous[1] and previous_device == ARGV[2] then
    -- Переход со старого формата: текущий счётчик принадлежит только тому же трекеру.
    previous = redis.call("HMGET", position, "sequence", "event_id", "signature", "received_at")
    if previous[2] == ARGV[1] and not previous[3] then
        local fields = redis.call("HMGET", position, "event_id", "device_id", "vehicle_id", "brigade_id",
            "sequence", "latitude", "longitude", "speed_kmh", "heading", "accuracy_meters",
            "altitude_meters", "simulated", "recorded_at")
        previous[3] = cjson.encode(fields)
    end
end

local signature = cjson.encode({unpack(ARGV, 1, 13)})
if previous[2] == ARGV[1] then
    if previous[3] and previous[3] ~= signature then return {0, ""} end
    return {2, previous[4] or ARGV[14]}
end

local sequence = ARGV[5]
if previous[1] and (#sequence < #previous[1] or (#sequence == #previous[1] and sequence <= previous[1])) then
    return {0, ""}
end

redis.call("HSET", device, "sequence", sequence, "event_id", ARGV[1],
    "signature", signature, "received_at", ARGV[14])
redis.call("EXPIRE", device, ARGV[18])

-- Старые UTC timestamps имели переменную длину дробной части.
local function order_key(value)
    local fraction = string.match(value, "%.(%d+)Z$") or ""
    return string.sub(value, 1, 19) .. "." .. string.sub(fraction .. "000000000", 1, 9)
end

local previous_time = redis.call("HGET", position, "recorded_at")
if previous_time then
    local current, incoming = order_key(previous_time), order_key(ARGV[13])
    if incoming < current or (incoming == current and previous_device and ARGV[2] < previous_device) then
        -- Точка идёт только в историю. Она не оживляет чужую или более новую позицию.
        return {3, ARGV[14]}
    end
end

redis.call("HSET", KEYS[1],
    "event_id", ARGV[1],
    "device_id", ARGV[2],
    "vehicle_id", ARGV[3],
    "brigade_id", ARGV[4],
    "sequence", ARGV[5],
    "latitude", ARGV[6],
    "longitude", ARGV[7],
    "speed_kmh", ARGV[8],
    "heading", ARGV[9],
    "accuracy_meters", ARGV[10],
    "altitude_meters", ARGV[11],
    "simulated", ARGV[12],
    "recorded_at", ARGV[13],
    "received_at", ARGV[14],
    "received_at_unix_ms", ARGV[15],
    "signal_status", ARGV[16],
    "stale_after", ARGV[17])
redis.call("EXPIRE", KEYS[1], ARGV[18])
redis.call("SET", KEYS[2], ARGV[4], "EX", ARGV[18])
redis.call("SET", KEYS[3], ARGV[4], "EX", ARGV[18])
redis.call("GEOADD", KEYS[4], ARGV[7], ARGV[6], ARGV[4])
redis.call("ZADD", KEYS[5], ARGV[15], ARGV[4])
redis.call("XADD", KEYS[6], "MAXLEN", "~", 100000, "*",
    "event_id", ARGV[1],
    "event_type", "VehiclePositionUpdated",
    "event_version", ARGV[19],
    "brigade_id", ARGV[4],
    "vehicle_id", ARGV[3],
    "sequence", ARGV[5],
    "latitude", ARGV[6],
    "longitude", ARGV[7],
    "speed_kmh", ARGV[8],
    "accuracy_meters", ARGV[10],
    "simulated", ARGV[12],
    "occurred_at", ARGV[13])
return {1, ARGV[14]}
