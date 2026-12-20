package repository

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"ticket/models"
)

func TestTicketRepo_CreateRequest_MatchesIncidentWithinRadiusAndWindow(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	departmentID := uuid.New()

	first, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.751244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(first) error = %v, want nil", err)
	}

	second, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.751744, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(second) error = %v, want nil", err)
	}

	if !second.DuplicateMatched {
		t.Error("CreateRequest(second).DuplicateMatched = false, want true")
	}

	if second.Incident.ID != first.Incident.ID {
		t.Errorf(
			"CreateRequest(second).Incident.ID = %s, want %s",
			second.Incident.ID,
			first.Incident.ID,
		)
	}

	if second.Request.IncidentID == nil || *second.Request.IncidentID != first.Incident.ID {
		t.Errorf(
			"CreateRequest(second).Request.IncidentID = %v, want %s",
			second.Request.IncidentID,
			first.Incident.ID,
		)
	}
	var created, flagged, flaggedIncidents int
	err = db.QueryRow(ctx, `SELECT count(*), count(*) FILTER (
		WHERE payload->>'incident_created_from_request'='true'
	), count(*) FILTER (
		WHERE payload->>'incident_created_from_request'='true' AND aggregate_id=$1
	) FROM outbox_events WHERE event_type='ticket.created' AND aggregate_id IN ($1,$2,$3)`,
		first.Incident.ID, first.Request.ID, second.Request.ID).Scan(&created, &flagged, &flaggedIncidents)
	if err != nil || created != 3 || flagged != 1 || flaggedIncidents != 1 {
		t.Fatalf("created events: total=%d flagged=%d flagged incidents=%d (%v), want 3, 1, 1", created, flagged, flaggedIncidents, err)
	}
}

func TestTicketRepo_CreateRequest_CreatesIncidentOutsideWindow(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	departmentID := uuid.New()

	first, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.751244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(first) error = %v, want nil", err)
	}

	_, err = db.Exec(
		ctx,
		`UPDATE tickets SET created_at = $1 WHERE department_id = $2 AND id = $3`,
		time.Now().UTC().Add(-25*time.Hour),
		first.Incident.DepartmentID,
		first.Incident.ID,
	)

	if err != nil {
		t.Fatalf("expire first incident: %v", err)
	}

	second, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.751244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(second) error = %v, want nil", err)
	}

	if second.DuplicateMatched {
		t.Error("CreateRequest(second).DuplicateMatched = true, want false")
	}

	if second.Incident.ID == first.Incident.ID {
		t.Errorf("CreateRequest(second).Incident.ID = %s, want a new incident", second.Incident.ID)
	}
}

func TestTicketRepo_CreateRequest_CreatesIncidentOutsideRadius(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	departmentID := uuid.New()

	first, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.751244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(first) error = %v, want nil", err)
	}

	second, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.753244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(second) error = %v, want nil", err)
	}

	if second.DuplicateMatched {
		t.Error("CreateRequest(second).DuplicateMatched = true, want false")
	}

	if second.Incident.ID == first.Incident.ID {
		t.Errorf("CreateRequest(second).Incident.ID = %s, want a new incident", second.Incident.ID)
	}
}

func TestTicketRepo_AttachAndDetachRequest(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	departmentID := uuid.New()

	first, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.751244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(first) error = %v, want nil", err)
	}

	second, err := repo.CreateRequest(ctx, newRequestInput(departmentID, category.ID, 55.753244, 37.618423))

	if err != nil {
		t.Fatalf("CreateRequest(second) error = %v, want nil", err)
	}

	changedBy := uuid.New()
	attached, err := repo.AttachRequest(ctx, &models.AttachRequestInput{
		IncidentID: second.Incident.ID,
		RequestID:  first.Request.ID,
		ChangedBy:  changedBy,
		Reason:     "Same incident confirmed by dispatcher",
	})

	if err != nil {
		t.Fatalf("AttachRequest() error = %v, want nil", err)
	}

	if attached.IncidentID == nil || *attached.IncidentID != second.Incident.ID {
		t.Errorf("AttachRequest().IncidentID = %v, want %s", attached.IncidentID, second.Incident.ID)
	}

	detached, err := repo.DetachRequest(ctx, &models.DetachRequestInput{
		RequestID: first.Request.ID,
		ChangedBy: changedBy,
		Reason:    "Request belongs to another incident",
	})

	if err != nil {
		t.Fatalf("DetachRequest() error = %v, want nil", err)
	}

	if detached.IncidentID != nil {
		t.Errorf("DetachRequest().IncidentID = %v, want nil", detached.IncidentID)
	}
}

func TestTicketRepo_MultiDepartmentIncidentClosesAfterAllPartsComplete(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	first := createRequestForTest(t, repo, newRequestInput(
		uuid.New(),
		category.ID,
		55.751244,
		37.618423,
	))
	second := createRequestForTest(t, repo, newRequestInput(
		uuid.New(),
		category.ID,
		55.761244,
		37.618423,
	))
	changedBy := uuid.New()

	attached, err := repo.AttachRequest(ctx, &models.AttachRequestInput{
		IncidentID: first.Incident.ID,
		RequestID:  second.Request.ID,
		ChangedBy:  changedBy,
		Reason:     "Two departments must resolve the same city incident",
	})

	if err != nil {
		t.Fatalf("AttachRequest(cross-department) error = %v, want nil", err)
	}

	if attached.DepartmentID == first.Incident.DepartmentID {
		t.Fatalf(
			"AttachRequest(cross-department).DepartmentID = %s, want department different from %s",
			attached.DepartmentID,
			first.Incident.DepartmentID,
		)
	}

	requests, total, err := repo.ListIncidentRequests(ctx, &models.ListIncidentRequestsInput{
		IncidentID: first.Incident.ID,
		Limit:      100,
	})

	if err != nil {
		t.Fatalf("ListIncidentRequests() error = %v, want nil", err)
	}

	if total != 2 || len(requests) != 2 {
		t.Fatalf("ListIncidentRequests() = %d requests, total %d, want 2 and 2", len(requests), total)
	}

	departments := map[uuid.UUID]struct{}{}

	for _, request := range requests {
		departments[request.DepartmentID] = struct{}{}
	}

	if len(departments) != 2 {
		t.Errorf("ListIncidentRequests() department count = %d, want 2", len(departments))
	}

	setTicketStatusForTest(t, db, first.Incident, models.TicketStatusInProgress)
	setTicketStatusForTest(t, db, first.Request, models.TicketStatusInProgress)
	setTicketStatusForTest(t, db, second.Request, models.TicketStatusInProgress)

	_, err = repo.CompleteTicket(ctx, &models.CompleteTicketInput{
		TicketID:    first.Incident.ID,
		CompletedBy: changedBy,
	})

	if !errors.Is(err, models.ErrIncidentPartsIncomplete) {
		t.Fatalf("CompleteTicket(incident with incomplete parts) error = %v, want %v", err, models.ErrIncidentPartsIncomplete)
	}

	start := make(chan struct{})
	errorsByRequest := make(chan error, 2)
	var workers sync.WaitGroup

	for _, request := range []*models.Ticket{first.Request, second.Request} {
		request := request
		workers.Add(1)

		go func() {
			defer workers.Done()
			<-start

			_, completeErr := repo.CompleteTicket(ctx, &models.CompleteTicketInput{
				TicketID:    request.ID,
				CompletedBy: changedBy,
			})
			errorsByRequest <- completeErr
		}()
	}

	close(start)
	workers.Wait()
	close(errorsByRequest)

	for completeErr := range errorsByRequest {

		if completeErr != nil {
			t.Errorf("CompleteTicket(concurrent part) error = %v, want nil", completeErr)
		}

	}

	incident, err := repo.GetTicketByID(ctx, first.Incident.ID)

	if err != nil {
		t.Fatalf("GetTicketByID(incident) error = %v, want nil", err)
	}

	if incident.Status != models.TicketStatusDone {
		t.Errorf("GetTicketByID(incident).Status = %s, want %s", incident.Status, models.TicketStatusDone)
	}

	if incident.CompletedAt == nil {
		t.Error("GetTicketByID(incident).CompletedAt = nil, want timestamp")
	}
}

func TestTicketRepo_CreateRequest_ReusesExternalRequest(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	externalSystemID := uuid.New()
	externalID := "external-request-42"

	in := newRequestInput(uuid.New(), category.ID, 55.751244, 37.618423)
	in.ExternalSystemID = &externalSystemID
	in.ExternalID = &externalID

	first, err := repo.CreateRequest(ctx, in)

	if err != nil {
		t.Fatalf("CreateRequest(first) error = %v, want nil", err)
	}

	second, err := repo.CreateRequest(ctx, in)

	if err != nil {
		t.Fatalf("CreateRequest(second) error = %v, want nil", err)
	}

	if second.Request.ID != first.Request.ID {
		t.Errorf("CreateRequest(second).Request.ID = %s, want %s", second.Request.ID, first.Request.ID)
	}

	if second.Incident.ID != first.Incident.ID {
		t.Errorf("CreateRequest(second).Incident.ID = %s, want %s", second.Incident.ID, first.Incident.ID)
	}
}

func TestReportCancellationDoesNotCancelWorkAndOnlyOneDispatchIsRequested(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()
	ctx := t.Context()
	repo := NewRepository(DBPools{Write: db, Read: db})
	dept := uuid.New()
	category := createTestCategory(t, repo)
	firstIn := newRequestInput(dept, category.ID, 55.75, 37.61)
	firstIn.ReportOnly, firstIn.Priority = true, models.TicketPriorityEmergency
	first := createRequestForTest(t, repo, firstIn)
	secondIn := newRequestInput(dept, category.ID, 55.75, 37.61)
	secondIn.ReportOnly, secondIn.Priority = true, models.TicketPriorityEmergency
	second := createRequestForTest(t, repo, secondIn)
	if first.Incident.ID != second.Incident.ID || first.Request.DispatchKind != models.DispatchReport || second.Request.DispatchKind != models.DispatchReport || first.Incident.DispatchKind != models.DispatchIncidentWork {
		t.Fatalf("unexpected report/work roles: %+v %+v", first, second)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE event_type='ticket.created' AND payload->>'dispatch_required'='true' AND aggregate_id IN ($1,$2,$3)`, first.Incident.ID, first.Request.ID, second.Request.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("work dispatch events = %d, err=%v; want 1", n, err)
	}
	crew := uuid.New()
	if _, err := repo.AssignBrigade(ctx, &models.AssignBrigadeInput{TicketID: second.Request.ID, BrigadeID: crew, AssignedBy: secondIn.UserID}); !errors.Is(err, models.ErrInvalidStatusTransition) {
		t.Fatalf("assigning report: %v", err)
	}
	if _, err := repo.CancelTicket(ctx, &models.CancelTicketInput{TicketID: first.Request.ID, CanceledBy: firstIn.UserID, Reason: "withdrawn"}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AssignBrigade(ctx, &models.AssignBrigadeInput{TicketID: first.Incident.ID, BrigadeID: crew, AssignedBy: firstIn.UserID}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ChangeTicketStatus(ctx, &models.ChangeTicketStatusInput{TicketID: first.Incident.ID, NewStatus: models.TicketStatusInProgress, ChangedBy: firstIn.UserID}); err != nil {
		t.Fatal(err)
	}
	// Общий вход должен завершить сообщения и опубликовать тот же канонический результат.
	if _, err := repo.ChangeTicketStatus(ctx, &models.ChangeTicketStatusInput{
		TicketID: first.Incident.ID, NewStatus: models.TicketStatusDone, ChangedBy: firstIn.UserID,
	}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uuid.UUID]models.TicketStatus{first.Request.ID: models.TicketStatusCanceled, second.Request.ID: models.TicketStatusDone, first.Incident.ID: models.TicketStatusDone} {
		got, err := repo.GetTicketByID(ctx, id)
		if err != nil || got.Status != want {
			t.Fatalf("ticket %s=%+v (%v), want %s", id, got, err, want)
		}
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE event_type='ticket.report_settled' AND aggregate_id=$1 AND payload->>'user_id'=$2`, second.Request.ID, secondIn.UserID.String()).Scan(&n); err != nil || n != 1 {
		t.Fatalf("notify remaining reporter = %d (%v)", n, err)
	}
}

func TestSummaryWithCancelledPartRequiresExplicitDecision(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})
	cat := createTestCategory(t, repo)
	input := newRequestInput(uuid.New(), cat.ID, 55.75, 37.61)
	input.IntakeKind = "WORK_PART"
	result := createRequestForTest(t, repo, input)

	cancel := &models.CancelTicketInput{TicketID: result.Incident.ID, CanceledBy: uuid.New(), Reason: "work withdrawn"}
	if _, err := repo.CancelTicket(ctx, cancel); !errors.Is(err, models.ErrIncidentPartsIncomplete) {
		t.Fatalf("cannot abandon active work: %v", err)
	}

	cancel.TicketID = result.Request.ID
	if _, err := repo.CancelTicket(ctx, cancel); err != nil {
		t.Fatal(err)
	}

	if _, err := repo.DetachRequest(ctx, &models.DetachRequestInput{
		RequestID: result.Request.ID, ChangedBy: cancel.CanceledBy, Reason: "detach after cancellation",
	}); !errors.Is(err, models.ErrTicketTerminalState) {
		t.Fatalf("terminal child must keep its original history: %v", err)
	}

	cancel.TicketID = result.Incident.ID
	closed, err := repo.CancelTicket(ctx, cancel)
	if err != nil || closed.Status != models.TicketStatusCanceled {
		t.Fatalf("explicit final decision: %+v, %v", closed, err)
	}
}

func TestKnownAssetsWithinRadiusDoNotMerge(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()
	repo := NewRepository(DBPools{Write: db, Read: db})
	cat := createTestCategory(t, repo)
	in := newRequestInput(uuid.New(), cat.ID, 55.75, 37.61)
	firstAsset, secondAsset := uuid.New(), uuid.New()
	in.AssetID = &firstAsset
	first := createRequestForTest(t, repo, in)
	in.AssetID = &secondAsset
	second := createRequestForTest(t, repo, in)
	again := createRequestForTest(t, repo, in)
	if first.Incident.ID == second.Incident.ID || second.DuplicateMatched || again.Incident.ID != second.Incident.ID {
		t.Fatalf("known assets matched incorrectly: %v %v %v", first.Incident.ID, second.Incident.ID, again.Incident.ID)
	}
}

func newRequestInput(
	departmentID uuid.UUID,
	categoryID uuid.UUID,
	latitude float64,
	longitude float64,
) *models.CreateRequestInput {
	return &models.CreateRequestInput{
		DepartmentID: departmentID,
		CategoryID:   categoryID,
		UserID:       uuid.New(),
		Title:        "Street light is not working",
		Description:  "Street light is not working near the building",
		Priority:     models.TicketPriorityMedium,
		Address:      "Main street 1",
		Latitude:     latitude,
		Longitude:    longitude,
	}
}

func createRequestForTest(
	t *testing.T,
	repo *Repository,
	in *models.CreateRequestInput,
) *models.CreateRequestResult {
	t.Helper()

	result, err := repo.CreateRequest(context.Background(), in)

	if err != nil {
		t.Fatalf("CreateRequest() error = %v, want nil", err)
	}

	return result
}

func setTicketStatusForTest(
	t *testing.T,
	db interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	},
	ticket *models.Ticket,
	status models.TicketStatus,
) {
	t.Helper()

	_, err := db.Exec(
		context.Background(),
		`UPDATE tickets SET status = $1, updated_at = now() WHERE department_id = $2 AND id = $3`,
		status,
		ticket.DepartmentID,
		ticket.ID,
	)

	if err != nil {
		t.Fatalf("setTicketStatusForTest(%s, %s) error = %v, want nil", ticket.ID, status, err)
	}
}
