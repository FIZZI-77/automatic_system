package repository

import (
	"context"
	"errors"
	"testing"
	"time"

	"location/models"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// TestTrackerReplacementDoesNotPublishOlderMeasurement исполняет рабочий Lua-контракт на двух устройствах.
func TestTrackerReplacementDoesNotPublishOlderMeasurement(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	repo := NewCurrentLocationRepo(client)
	repo.now = func() time.Time { return now }
	first := models.RecordPositionInput{
		EventID:      uuid.New(),
		EventVersion: 1,
		OccurredAt:   now.Add(-time.Minute),
		DeviceID:     "tracker-a",
		VehicleID:    uuid.New(),
		BrigadeID:    uuid.New(),
		Sequence:     9007199254740993,
		Latitude:     55,
		Longitude:    37,
		Simulated:    true,
	}

	old, err := repo.SaveCurrentLocation(ctx, &first)
	if err != nil {
		t.Fatal(err)
	}
	if old.SignalStatus != models.SignalStatusStale {
		t.Fatalf("delayed sample is %s", old.SignalStatus)
	}

	fresh, err := repo.GetCurrentLocations(ctx, &models.GetCurrentLocationsInput{BrigadeIDs: []uuid.UUID{first.BrigadeID}})
	if err != nil || len(fresh.Missing) != 1 {
		t.Fatalf("old sample escaped fresh filter: %+v, %v", fresh, err)
	}

	replacement := first
	replacement.EventID = uuid.New()
	replacement.DeviceID = "tracker-b"
	replacement.VehicleID = uuid.New()
	replacement.Sequence = 1
	replacement.OccurredAt = now.Add(-time.Second)
	if _, err := repo.SaveCurrentLocation(ctx, &replacement); err != nil {
		t.Fatalf("replace tracker: %v", err)
	}

	late := first
	late.EventID = uuid.New()
	late.Sequence++
	late.OccurredAt = now.Add(-10 * time.Second)
	got, err := repo.SaveCurrentLocation(ctx, &late)
	if err != nil || got.Duplicate || got.Position.DeviceID != first.DeviceID {
		t.Fatalf("late point: %+v, %v", got, err)
	}

	now = now.Add(time.Second)
	retry, err := repo.SaveCurrentLocation(ctx, &late)
	if err != nil || !retry.Duplicate || !retry.Position.ReceivedAt.Equal(got.Position.ReceivedAt) {
		t.Fatalf("duplicate moved receipt: %+v, %v", retry, err)
	}

	changed := late
	changed.Latitude++
	if _, err := repo.SaveCurrentLocation(ctx, &changed); !errors.Is(err, models.ErrOutOfOrderPosition) {
		t.Fatalf("modified duplicate accepted: %v", err)
	}

	for _, input := range []models.GetCurrentLocationInput{
		{SubjectType: models.SubjectTypeDevice, SubjectID: first.DeviceID},
		{SubjectType: models.SubjectTypeVehicle, SubjectID: first.VehicleID.String()},
	} {
		if _, err := repo.GetCurrentLocation(ctx, &input); !errors.Is(err, models.ErrNotFound) {
			t.Fatalf("stale subject returned replacement: %v", err)
		}
	}

	current, err := repo.GetCurrentLocation(ctx, &models.GetCurrentLocationInput{SubjectType: models.SubjectTypeBrigade, SubjectID: first.BrigadeID.String()})
	if err != nil || current.Location.Position.EventID != replacement.EventID {
		t.Fatalf("unexpected current position: %+v, %v", current, err)
	}

	events, err := client.XRange(ctx, signalEventsKey, "-", "+").Result()
	if err != nil || len(events) != 2 || events[1].Values["simulated"] != "true" {
		t.Fatalf("unexpected live stream: %+v, %v", events, err)
	}
}
