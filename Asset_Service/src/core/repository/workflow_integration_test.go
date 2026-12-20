//go:build integration

package repository

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"asset/models"
)

func TestAssetIncidentRepairAndPredictionOutbox(t *testing.T) {
	pool := peripheralPool(t)
	r := NewAssetRepoStruct(pool)
	ctx := t.Context()
	v, err := r.Create(ctx, models.CreateInput{Asset: models.Asset{DepartmentID: uuid.New(), Name: "pump", Type: "pump", Geometry: `{"type":"Point","coordinates":[37,55]}`, Criticality: .5, InspectionIntervalDays: 30}, ActorID: uuid.New()})
	if err != nil {
		t.Fatalf("Create = %v", err)
	}
	for range 2 {
		if _, err := r.RecordIncident(ctx, models.Incident{AssetID: v.ID, FailureType: "leak", OccurredAt: time.Now().UTC(), Source: "manual", Priority: "HIGH"}); err != nil {
			t.Fatalf("RecordIncident = %v", err)
		}
	}
	got, err := r.Get(ctx, v.ID)
	if err != nil || got.Status != models.StatusDamaged {
		t.Fatalf("Get(damaged) = %+v, %v", got, err)
	}
	facts, err := r.RiskFacts(ctx, v.ID, time.Now().UTC())
	if err != nil || facts.Incidents90 != 2 || facts.Repeat90 != 1 {
		t.Fatalf("RiskFacts = %+v, %v; want 2 incidents and 1 repeat", facts, err)
	}
	if _, err := r.CompleteRepair(ctx, models.Repair{AssetID: v.ID, CompletedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("CompleteRepair = %v", err)
	}
	got, err = r.Get(ctx, v.ID)
	if err != nil || got.Status != models.StatusActive || got.LastRepairAt == nil {
		t.Fatalf("Get(repaired) = %+v, %v", got, err)
	}
	facts, err = r.RiskFacts(ctx, v.ID, time.Now().UTC())
	if err != nil {
		t.Fatalf("RiskFacts(after repair) = %v", err)
	}

	prediction := models.Prediction{
		AssetID:       v.ID,
		FactsRevision: facts.Revision,
		Score:         80,
		Probability:   76.6,
		Level:         models.RiskCritical,
		Factors:       []string{"repeated failures"},
		Action:        "inspect",
		CalculatedAt:  time.Now().UTC(),
	}
	if err := r.SavePrediction(ctx, prediction); err != nil {
		t.Fatalf("SavePrediction = %v", err)
	}
	p, err := r.GetPrediction(ctx, v.ID)
	if err != nil || p.Score != 80 || p.Level != models.RiskCritical {
		t.Fatalf("GetPrediction = %+v, %v", p, err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE aggregate_id=$1`, v.ID).Scan(&count); err != nil || count < 5 {
		t.Fatalf("asset outbox = %d, %v; want at least 5 events", count, err)
	}
}

func TestAssetIncidentHistoryChronologyAndReplay(t *testing.T) {
	repo := NewAssetRepoStruct(peripheralPool(t))
	ctx := t.Context()
	asset, err := repo.Create(ctx, models.CreateInput{Asset: models.Asset{
		DepartmentID: uuid.New(), Name: "lamp", Type: "LIGHT",
		Geometry: `{"type":"Point","coordinates":[37,55]}`, Criticality: .5, InspectionIntervalDays: 30,
	}, ActorID: uuid.New()})
	if err != nil {
		t.Fatalf("Create = %v", err)
	}

	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	ticketID := uuid.New()
	projected := models.Incident{
		AssetID: asset.ID, TicketID: &ticketID, FailureType: "leak",
		OccurredAt: now, Source: "TICKET", Priority: "HIGH",
	}
	for range 2 {
		if err := repo.RecordTicketIncident(ctx, projected); err != nil {
			t.Fatalf("RecordTicketIncident = %v", err)
		}
	}
	firstPage, total, err := repo.ListIncidents(ctx, asset.ID, 1, 0)
	if err != nil || total != 1 || len(firstPage) != 1 {
		t.Fatalf("ListIncidents(after replay) = %+v, %d, %v; want one record", firstPage, total, err)
	}
	if firstPage[0].Repeated || firstPage[0].TicketID == nil || *firstPage[0].TicketID != ticketID {
		t.Fatalf("projected incident = %+v; want first incident for ticket %s", firstPage[0], ticketID)
	}

	older, err := repo.RecordIncident(ctx, models.Incident{
		AssetID: asset.ID, FailureType: "leak", OccurredAt: now.AddDate(0, 0, -1), Source: "WEB", Priority: "HIGH",
	})
	if err != nil || older.Repeated {
		t.Fatalf("RecordIncident(older) = %+v, %v; want no prior occurrence", older, err)
	}
	all, total, err := repo.ListIncidents(ctx, asset.ID, 20, 0)
	if err != nil || total != 2 || len(all) != 2 || !all[0].Repeated || all[1].Repeated || all[1].ID != older.ID {
		t.Fatalf("ListIncidents(backdated) = %+v, %d, %v; want the later incident marked repeated", all, total, err)
	}
}

func TestHistoryDoesNotRestoreAssetAndPlanIsAppliedOnce(t *testing.T) {
	pool := peripheralPool(t)
	repo := NewAssetRepoStruct(pool)
	ctx := t.Context()
	at := time.Now().UTC().Truncate(time.Microsecond)

	asset, err := repo.Create(ctx, models.CreateInput{Asset: models.Asset{
		DepartmentID: uuid.New(), Name: "water pump", Type: "PUMP", District: "north",
		Geometry: `{"type":"Point","coordinates":[37,55]}`, InspectionIntervalDays: 30,
	}, ActorID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := repo.CompleteRepair(ctx, models.Repair{AssetID: asset.ID, CompletedAt: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ChangeStatus(ctx, asset.ID, models.StatusDecommissioned, uuid.New(), "end of service"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CompleteRepair(ctx, models.Repair{AssetID: asset.ID, CompletedAt: at.AddDate(0, 0, -1)}); err != nil {
		t.Fatal(err)
	}

	current, err := repo.Get(ctx, asset.ID)
	if err != nil || current.Status != models.StatusDecommissioned || current.LastRepairAt == nil || !current.LastRepairAt.Equal(at) {
		t.Fatalf("asset after backdated repair: %+v, %v", current, err)
	}

	plan, err := repo.CreatePlan(ctx, models.Plan{AssetID: asset.ID, Kind: "check", IntervalDays: 7, NextDueAt: at})
	if err != nil {
		t.Fatal(err)
	}
	inspection := models.Inspection{
		AssetID: asset.ID, InspectorID: uuid.New(), Kind: "check", Result: "ok", ConditionScore: 0.75, InspectedAt: at,
	}

	facts, err := repo.RiskFacts(ctx, asset.ID, at)
	if err != nil {
		t.Fatal(err)
	}
	prediction := models.Prediction{AssetID: asset.ID, FactsRevision: facts.Revision, Level: models.RiskLow, CalculatedAt: at}
	if err := repo.SavePrediction(ctx, prediction); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.RecordInspection(ctx, inspection); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetPrediction(ctx, asset.ID); !IsNotFound(err) {
		t.Fatalf("GetPrediction after changed facts = %v; want miss", err)
	}
	if err := repo.SavePrediction(ctx, prediction); !errors.Is(err, models.ErrRiskFactsChanged) {
		t.Fatalf("SavePrediction after changed facts = %v; want conflict", err)
	}

	plans, total, err := repo.DuePlans(ctx, &asset.DepartmentID, at, 10, 0)
	if err != nil || total != 1 || len(plans) != 1 || plans[0].ID != plan.ID {
		t.Fatalf("unlinked inspection advanced plan: plans=%v total=%d err=%v", plans, total, err)
	}
	inspection.PlanID = &plan.ID
	first, err := repo.RecordInspection(ctx, inspection)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := repo.RecordInspection(ctx, inspection)
	if err != nil || replay.ID != first.ID {
		t.Fatalf("replayed planned inspection = %+v, %v", replay, err)
	}
	inspection.Result = "different report"
	if _, err := repo.RecordInspection(ctx, inspection); err == nil {
		t.Fatal("same plan and timestamp with different results accepted")
	}

	var count int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE aggregate_id=$1 AND event_type='asset.INSPECTION_RECORDED'
		AND payload->>'asset_type'='PUMP' AND payload->>'district'='north'`, asset.ID).Scan(&count)
	if err != nil || count != 2 {
		t.Fatalf("inspection outbox count = %d, %v; want one unlinked and one planned", count, err)
	}
	plans, total, err = repo.DuePlans(ctx, &asset.DepartmentID, at.AddDate(0, 0, 7), 10, 0)
	if err != nil || total != 1 || len(plans) != 1 || plans[0].LastCompletedAt == nil || !plans[0].LastCompletedAt.Equal(at) || !plans[0].NextDueAt.Equal(at.AddDate(0, 0, 7)) {
		t.Fatalf("updated plan = %+v, %v", plans, err)
	}
}
