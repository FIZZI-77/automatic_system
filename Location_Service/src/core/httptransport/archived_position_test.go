package httptransport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"location/models"
	"location/src/core/repository"
	"location/src/core/service"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// recordedHistory сохраняет принятые точки так, чтобы тест видел передачу в историю без PostgreSQL.
type recordedHistory struct{ points []*models.Position }

func (h *recordedHistory) Add(p *models.Position) error {
	h.points = append(h.points, p)
	return nil
}

// TestTrackerHTTPIngestKeepsLateFixInHistory проходит от публичной ручки до настоящего Lua-скрипта.
func TestTrackerHTTPIngestKeepsLateFixInHistory(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := repository.NewCurrentLocationRepo(client)
	history := new(recordedHistory)
	positions := service.NewPositionServiceStructWithHistory(repository.NewRepository(store, nil, nil), history)
	handler := New(&service.Service{PositionService: positions}, "test-key").Routes()

	current := envelope{EventID: uuid.NewString(), EventType: "VehiclePositionUpdated", EventVersion: 1, OccurredAt: time.Now().UTC().Add(-time.Second)}
	current.Payload.DeviceID = "device-a"
	current.Payload.VehicleID = uuid.NewString()
	current.Payload.BrigadeID = uuid.NewString()
	current.Payload.Sequence = 1
	current.Payload.Latitude = 55
	current.Payload.Longitude = 37
	current.Payload.Simulated = true

	late := current
	late.EventID = uuid.NewString()
	late.Payload.Sequence = 2
	late.OccurredAt = current.OccurredAt.Add(-time.Hour)
	for _, input := range []envelope{current, late, late} {
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}

		request := httptest.NewRequest(http.MethodPost, "/v1/positions", bytes.NewReader(data))
		request.Header.Set("X-Transponder-Key", "test-key")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusAccepted {
			t.Fatalf("HTTP %d: %s", response.Code, response.Body.String())
		}
	}

	if len(history.points) != 2 || history.points[1].EventID.String() != late.EventID || !history.points[1].RecordedAt.Equal(late.OccurredAt) || !history.points[1].ReceivedAt.After(late.OccurredAt) {
		t.Fatalf("wrong measurement or duplicate history: %+v", history.points)
	}

	got, err := store.GetCurrentLocation(context.Background(), &models.GetCurrentLocationInput{SubjectType: models.SubjectTypeDevice, SubjectID: current.Payload.DeviceID})
	if err != nil || got.Location.Position.EventID.String() != current.EventID {
		t.Fatalf("late event moved live map: %+v, %v", got, err)
	}
}
