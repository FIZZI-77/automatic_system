//go:build integration

package repository

import (
	"context"
	"math"
	"os"
	"testing"
	"time"

	"analytics/models"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
)

func TestOperationalInsightsInClickHouse(t *testing.T) {
	address := os.Getenv("CLICKHOUSE_TEST_ADDR")

	if address == "" {
		t.Skip("CLICKHOUSE_TEST_ADDR is not set")
	}

	ctx := context.Background()
	db, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{address},
		Auth: clickhouse.Auth{Database: "analytics", Username: "analytics", Password: os.Getenv("CLICKHOUSE_TEST_PASSWORD")},
	})

	if err != nil {
		t.Fatalf("clickhouse.Open() error = %v", err)
	}

	t.Cleanup(func() { _ = db.Close() })
	repository := NewAnalyticsRepoStruct(db)
	departmentID := uuid.NewString()
	brigadeID := uuid.NewString()
	ticketAssigned := uuid.NewString()
	ticketQueued := uuid.NewString()
	ticketRepeated := uuid.NewString()
	assetID := uuid.NewString()
	routeID := uuid.NewString()
	shiftID := uuid.NewString()
	start := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Millisecond)

	events := []models.Event{
		analyticsEvent(ticketAssigned, "ticket.created", start, map[string]any{"ticket_id": ticketAssigned, "department_id": departmentID, "asset_id": assetID, "status": "NEW"}),
		analyticsEvent(ticketAssigned, "ticket.assigned", start.Add(time.Minute), map[string]any{
			"ticket_id":     ticketAssigned,
			"department_id": departmentID,
			"brigade_id":    brigadeID,
			"status":        "ASSIGNED",
		}),
		analyticsEvent(ticketAssigned, "ticket.status_changed", start.Add(4*time.Minute), map[string]any{
			"ticket_id":     ticketAssigned,
			"department_id": departmentID,
			"brigade_id":    brigadeID,
			"status":        "IN_PROGRESS",
		}),
		analyticsEvent(ticketAssigned, "ticket.completed", start.Add(10*time.Minute), map[string]any{
			"ticket_id":     ticketAssigned,
			"department_id": departmentID,
			"brigade_id":    brigadeID,
			"status":        "DONE",
		}),
		analyticsEvent(ticketQueued, "ticket.created", start.Add(2*time.Minute), map[string]any{"ticket_id": ticketQueued, "department_id": departmentID, "status": "NEW"}),
		analyticsEvent(ticketRepeated, "ticket.created", start.Add(time.Minute), map[string]any{"ticket_id": ticketRepeated, "department_id": departmentID, "asset_id": assetID, "status": "NEW"}),
		analyticsEvent(ticketRepeated, "ticket.assigned", start.Add(2*time.Minute), map[string]any{
			"ticket_id":     ticketRepeated,
			"department_id": departmentID,
			"asset_id":      assetID,
			"brigade_id":    brigadeID,
			"status":        "ASSIGNED",
		}),
		analyticsEvent(ticketRepeated, "ticket.status_changed", start.Add(3*time.Minute), map[string]any{
			"ticket_id":     ticketRepeated,
			"department_id": departmentID,
			"asset_id":      assetID,
			"brigade_id":    brigadeID,
			"status":        "IN_PROGRESS",
		}),
		analyticsEvent(ticketRepeated, "ticket.completed", start.Add(8*time.Minute), map[string]any{
			"ticket_id":     ticketRepeated,
			"department_id": departmentID,
			"asset_id":      assetID,
			"brigade_id":    brigadeID,
			"status":        "DONE",
		}),
		analyticsEvent(routeID, "routing.route.created.v1", start.Add(2*time.Minute), map[string]any{
			"id":               routeID,
			"ticket_id":        ticketRepeated,
			"brigade_id":       brigadeID,
			"status":           "PLANNED",
			"revision":         0,
			"distance_meters":  12000.0,
			"duration_seconds": 900.0,
			"destination":      map[string]any{"latitude": 55.75, "longitude": 37.61},
		}),
		analyticsEvent(routeID, "routing.route.recalculated.v1", start.Add(3*time.Minute), map[string]any{
			"id":               routeID,
			"ticket_id":        ticketRepeated,
			"brigade_id":       brigadeID,
			"status":           "PLANNED",
			"revision":         1,
			"distance_meters":  10000.0,
			"duration_seconds": 800.0,
			"destination":      map[string]any{"latitude": 55.75, "longitude": 37.61},
		}),
		analyticsEvent(shiftID, "BrigadeShiftStarted", start, map[string]any{"shift_id": shiftID, "brigade_id": brigadeID, "department_id": departmentID}),
		analyticsEvent(shiftID, "BrigadeShiftEnded", start.Add(15*time.Minute), map[string]any{"shift_id": shiftID, "brigade_id": brigadeID, "department_id": departmentID}),
	}
	orphanCompletion := analyticsEvent(uuid.NewString(), "ticket.completed", start.Add(11*time.Minute), map[string]any{
		"ticket_id":     uuid.NewString(),
		"department_id": departmentID,
		"brigade_id":    brigadeID,
		"status":        "DONE",
	})
	events = append(events, orphanCompletion)
	positionEvent := models.Event{
		ID: uuid.NewString(), Type: "VehiclePositionUpdated", Topic: "locations.events.v1",
		Payload: map[string]any{
			"brigade_id":      brigadeID,
			"speed_kmh":       "12.5",
			"accuracy_meters": "8",
			"occurred_at":     start.Add(2 * time.Minute).Format(time.RFC3339Nano),
		},
		Timestamp: start.Add(2 * time.Minute), Version: 1, ProjectionEligible: true,
	}
	physical := false
	arrivalEvent := analyticsPosition(brigadeID, start.Add(6*time.Minute), &physical)
	slaEvent := models.Event{
		ID: uuid.NewString(), Type: "SLA_RESOLUTION_BREACHED", Topic: "sla.events.v1",
		Payload:   map[string]any{"ticket_id": ticketAssigned, "occurred_at": start.Add(9 * time.Minute).Format(time.RFC3339Nano)},
		Timestamp: start.Add(9 * time.Minute), Version: 1, ProjectionEligible: true,
	}
	// Более ранние точки не подтверждают фактическое прибытие: одна учебная, у второй нет источника.
	unknownPoint := analyticsPosition(brigadeID, start.Add(4*time.Minute), nil)
	training := true
	trainingPoint := analyticsPosition(brigadeID, start.Add(5*time.Minute), &training)
	events = append(events, positionEvent, arrivalEvent, slaEvent, unknownPoint, trainingPoint)
	for _, event := range events {

		if err = repository.Store(ctx, event); err != nil {
			t.Fatalf("Store(%s) error = %v", event.Type, err)
		}

	}
	t.Cleanup(func() {
		ids := make([]string, 0, len(events))
		for _, event := range events {
			ids = append(ids, event.ID)
		}

		_ = db.Exec(context.Background(), "DELETE FROM domain_events WHERE event_id IN (?)", ids)
		_ = db.Exec(context.Background(), "DELETE FROM domain_events_projection_v1 WHERE event_id IN (?)", ids)
	})
	from := start.Add(-time.Second)
	to := start.Add(15 * time.Minute)
	insights, err := repository.OperationalInsights(ctx, models.Filter{From: &from, To: &to, DepartmentID: &departmentID})

	if err != nil {
		t.Fatalf("OperationalInsights() error = %v", err)
	}

	if insights.DepartureTime.SampleCount != 2 || insights.DepartureTime.AverageSeconds != 60 {
		t.Errorf("DepartureTime = %+v, want two assigned tickets departing after 60 seconds", insights.DepartureTime)
	}

	if insights.QueueAge.ActiveUnassigned != 1 || math.Abs(insights.QueueAge.Age.AverageSeconds-780) > 0.001 {
		t.Errorf("QueueAge = %+v, want one 780-second item", insights.QueueAge)
	}

	if insights.Routing.Routes != 1 || insights.Routing.Recalculations != 1 || insights.Routing.AverageDistanceKM != 10 || insights.Routing.KilometersPerCompletedTicket != 10 {
		t.Errorf("Routing = %+v, want one route, one recalculation and 10 km", insights.Routing)
	}

	if insights.Routing.ETASampleCount != 1 || insights.Routing.ETAMeanAbsoluteErrorSeconds != 620 || insights.Routing.ETABiasSeconds != -620 || insights.Routing.ETAWithinFiveMinutesRate != 0 {
		t.Errorf("Routing ETA = %+v, want one sample with -620 second error from the first confirmed physical point", insights.Routing)
	}

	if insights.CapacityForecast.ObservedDays != 1 || insights.CapacityForecast.ForecastNextDay != 3 || insights.CapacityForecast.RequiredBrigades != 1 {
		t.Errorf("CapacityForecast = %+v, want one observed day, forecast 3 and one required brigade", insights.CapacityForecast)
	}

	shortEnd := start.Add(5 * time.Minute)
	beforePhysical, err := repository.etaAccuracy(ctx, models.Filter{From: &from, To: &shortEnd, DepartmentID: &departmentID})
	if err != nil || beforePhysical.ETASampleCount != 0 {
		t.Fatalf("etaAccuracy(before physical point) = %+v, %v; want no samples", beforePhysical, err)
	}

	performance, err := repository.BrigadePerformance(ctx, models.Filter{From: &from, To: &to, DepartmentID: &departmentID})

	if err != nil {
		t.Fatalf("BrigadePerformance() error = %v", err)
	}

	if performance.Completed != 3 || performance.ExecutionTime.SampleCount != 2 || performance.ExecutionTime.AverageSeconds != 330 || performance.RepeatedAssetTickets != 1 {
		t.Errorf("BrigadePerformance() = %+v, want completed=3 sampled=2 average=330 repeated=1", performance)
	}

	if performance.SLABreaches != 1 || math.Abs(performance.SLABreachRate-100.0/3.0) > 0.001 || !performance.ShiftMetricsAvailable {
		t.Errorf("BrigadePerformance SLA/shift = %+v, want one breach, 33.33%% and shift metrics", performance)
	}

	if performance.ShiftCount != 1 || math.Abs(performance.ShiftHours-0.25) > 0.001 || performance.CompletedPerShift != 3 || math.Abs(performance.UtilizationRate-73.333333) > 0.001 {
		t.Errorf("BrigadePerformance shifts = %+v, want one 15-minute shift, 3 completed/shift and 73.33%% utilization", performance)
	}

	// Первый маршрут построен до назначения в +2m, как делает Dispatch.
	// GPS до +2m не учитываем; соседние маршруты с просроченным/закрытым
	// назначением не должны получить образцов вообще.
	for _, event := range []models.Event{
		analyticsRoute(ticketRepeated, brigadeID, start.Add(90*time.Second)),
		analyticsPosition(brigadeID, start.Add(110*time.Second), &physical),
		analyticsRoute(ticketAssigned, brigadeID, start.Add(115*time.Second)),
		analyticsRoute(ticketRepeated, brigadeID, start.Add(9*time.Minute)),
		analyticsPosition(brigadeID, start.Add(12*time.Minute), &physical),
	} {
		events = append(events, event)
		if err := repository.Store(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	afterClosure, err := repository.etaAccuracy(ctx, models.Filter{From: &from, To: &to, DepartmentID: &departmentID})
	if err != nil || afterClosure.ETASampleCount != 2 || afterClosure.ETABiasSeconds != -325 {
		t.Fatalf("etaAccuracy(physical windows) = %+v, %v; want original -620s and pre-assignment route -30s", afterClosure, err)
	}
}

// analyticsRoute создаёт прогноз для заданной пары заявка–бригада.
func analyticsRoute(ticket, brigade string, at time.Time) models.Event {
	id := uuid.NewString()
	return analyticsEvent(id, "routing.route.created.v1", at, map[string]any{
		"id": id, "ticket_id": ticket, "brigade_id": brigade, "status": "PLANNED",
		"revision": 0, "duration_seconds": 300.0,
		"destination": map[string]any{"latitude": 55.75, "longitude": 37.61},
	})
}

// analyticsPosition создаёт точку рядом с целью; nil воспроизводит старый формат без признака источника.
func analyticsPosition(brigade string, at time.Time, simulated *bool) models.Event {
	payload := map[string]any{
		"brigade_id":      brigade,
		"latitude":        "55.7501",
		"longitude":       "37.6101",
		"speed_kmh":       "0",
		"accuracy_meters": "8",
	}
	if simulated != nil {
		payload["simulated"] = *simulated
	}

	id := uuid.NewString()
	return models.Event{
		ID:    id,
		Type:  "VehiclePositionUpdated",
		Topic: "locations.events.v1",
		Payload: map[string]any{
			"event_id":      id,
			"event_type":    "VehiclePositionUpdated",
			"event_version": 1,
			"occurred_at":   at.Format(time.RFC3339Nano),
			"payload":       payload,
		},
		Timestamp:          at,
		Version:            1,
		ProjectionEligible: true,
	}
}
