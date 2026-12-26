package simulator

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	VehicleID string
	BrigadeID string
	DeviceID  string
	TargetURL string
	APIKey    string
	RouteFile string
	Interval  time.Duration
	// ReplayStart задаёт UTC-время первого архивного измерения; пустое время включает реальный темп.
	ReplayStart time.Time
	// SequenceStart задаёт начальный счётчик конкретного устройства; ноль выбирает его по часам.
	SequenceStart  uint64
	RequestTimeout time.Duration
	RetryCount     int
	LoopRoute      bool
	DefaultSpeed   float64
	AccuracyMeters float64
}

func LoadConfig() (Config, error) {
	cfg := Config{
		VehicleID:      strings.TrimSpace(os.Getenv("VEHICLE_ID")),
		BrigadeID:      strings.TrimSpace(os.Getenv("BRIGADE_ID")),
		DeviceID:       strings.TrimSpace(os.Getenv("DEVICE_ID")),
		TargetURL:      strings.TrimSpace(os.Getenv("TARGET_URL")),
		APIKey:         strings.TrimSpace(os.Getenv("TRANSPONDER_API_KEY")),
		RouteFile:      envOrDefault("ROUTE_FILE", "routes/moscow-center.json"),
		Interval:       durationEnv("SEND_INTERVAL", 2*time.Second),
		RequestTimeout: durationEnv("REQUEST_TIMEOUT", 5*time.Second),
		RetryCount:     intEnv("RETRY_COUNT", 3),
		LoopRoute:      boolEnv("LOOP_ROUTE", true),
		DefaultSpeed:   floatEnv("DEFAULT_SPEED_KMH", 35),
		AccuracyMeters: floatEnv("GPS_ACCURACY_METERS", 5),
	}

	if cfg.VehicleID == "" {
		return Config{}, errors.New("VEHICLE_ID is required")
	}

	if cfg.BrigadeID == "" {
		return Config{}, errors.New("BRIGADE_ID is required")
	}

	if cfg.DeviceID == "" {
		cfg.DeviceID = "simulator-" + cfg.VehicleID
	}

	if cfg.Interval <= 0 {
		return Config{}, errors.New("SEND_INTERVAL must be positive")
	}

	if cfg.RequestTimeout <= 0 {
		return Config{}, errors.New("REQUEST_TIMEOUT must be positive")
	}

	if cfg.RetryCount < 0 {
		return Config{}, errors.New("RETRY_COUNT cannot be negative")
	}

	if cfg.DefaultSpeed < 0 {
		return Config{}, errors.New("DEFAULT_SPEED_KMH cannot be negative")
	}

	if cfg.AccuracyMeters < 0 {
		return Config{}, errors.New("GPS_ACCURACY_METERS cannot be negative")
	}

	if value := strings.TrimSpace(os.Getenv("REPLAY_START")); value != "" {
		start, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || start.After(time.Now()) {
			return Config{}, errors.New("REPLAY_START must be an RFC3339 timestamp in the past")
		}

		cfg.ReplayStart = start.UTC()
	}

	if value := strings.TrimSpace(os.Getenv("SEQUENCE_START")); value != "" {
		start, err := strconv.ParseUint(value, 10, 63)
		if err != nil || start == 0 {
			return Config{}, errors.New("SEQUENCE_START must be a positive signed 64-bit integer")
		}

		cfg.SequenceStart = start
	}

	return cfg, nil
}

func envOrDefault(key, fallback string) string {

	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}

	return fallback
}

func durationEnv(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))

	if value == "" {
		return fallback
	}

	parsed, err := time.ParseDuration(value)

	if err != nil {
		return fallback
	}

	return parsed
}

func intEnv(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))

	if value == "" {
		return fallback
	}

	parsed, err := strconv.Atoi(value)

	if err != nil {
		return fallback
	}

	return parsed
}

func floatEnv(key string, fallback float64) float64 {
	value := strings.TrimSpace(os.Getenv(key))

	if value == "" {
		return fallback
	}

	parsed, err := strconv.ParseFloat(value, 64)

	if err != nil {
		return fallback
	}

	return parsed
}

func boolEnv(key string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(key))

	if value == "" {
		return fallback
	}

	parsed, err := strconv.ParseBool(value)

	if err != nil {
		return fallback
	}

	return parsed
}

func (c Config) String() string {
	mode := "stdout"

	if c.TargetURL != "" {
		mode = c.TargetURL
	}

	return fmt.Sprintf("vehicle=%s brigade=%s device=%s target=%s interval=%s", c.VehicleID, c.BrigadeID, c.DeviceID, mode, c.Interval)
}
