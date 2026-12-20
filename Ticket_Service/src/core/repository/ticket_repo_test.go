package repository

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"ticket/models"
)

func TestGenericStatusRequiresBrigadeAndEmitsCanonicalCancellation(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})
	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)
	actor := uuid.New()

	command := &models.ChangeTicketStatusInput{
		TicketID: ticket.ID, ChangedBy: actor, NewStatus: models.TicketStatusAssigned,
	}

	if _, err := repo.ChangeTicketStatus(ctx, command); !errors.Is(err, models.ErrInvalidStatusTransition) {
		t.Fatalf("assignment without brigade: %v", err)
	}

	reason := "duplicate confirmed by dispatcher"
	command.NewStatus = models.TicketStatusCanceled
	command.Comment = &reason
	canceled, err := repo.ChangeTicketStatus(ctx, command)
	if err != nil || canceled.CanceledAt == nil {
		t.Fatalf("cancellation result = %+v, err = %v", canceled, err)
	}

	var count int
	err = db.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE aggregate_id=$1
		AND event_type='ticket.canceled' AND payload->>'actor_id'=$2`, ticket.ID, actor.String()).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("canonical cancellation with real actor: count=%d, err=%v", count, err)
	}
}

func TestDestinationChangeRespectsActiveTrip(t *testing.T) {
	address := "Новый адрес"
	lat, lon := 55.8, 37.6
	change := &models.UpdateTicketInput{Address: &address}

	ticket := &models.Ticket{Status: models.TicketStatusNew, Address: "Прежний адрес"}
	if err := validateDestinationChange(ticket, change); !errors.Is(err, models.ErrValidation) {
		t.Fatalf("new address without a point: %v", err)
	}

	change.Latitude, change.Longitude = &lat, &lon
	if err := validateDestinationChange(ticket, change); err != nil {
		t.Fatalf("new destination before assignment: %v", err)
	}

	for _, status := range []models.TicketStatus{models.TicketStatusAssigned, models.TicketStatusInProgress} {
		ticket.Status = status
		if err := validateDestinationChange(ticket, change); !errors.Is(err, models.ErrInvalidStatusTransition) {
			t.Fatalf("changed destination during %s: %v", status, err)
		}
		if err := validateDestinationChange(ticket, &models.UpdateTicketInput{}); err != nil {
			t.Fatalf("unrelated update during %s: %v", status, err)
		}
	}
}

func TestTicketRepo_CreateGetListUpdateTicket_CommonFlow(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)

	stored, err := repo.GetTicketByID(ctx, ticket.ID)

	if err != nil {
		t.Fatalf("failed to get ticket: %v", err)
	}

	if stored.Status != models.TicketStatusNew {
		t.Fatalf("expected status NEW, got %s", stored.Status)
	}

	status := models.TicketStatusNew
	priority := models.TicketPriorityMedium
	tickets, total, err := repo.ListTickets(ctx, &models.ListTicketsInput{
		DepartmentID: &ticket.DepartmentID,
		Status:       &status,
		Priority:     &priority,
		Limit:        10,
		Offset:       0,
		SortBy:       models.TicketSortByCreatedAt,
		SortOrder:    models.SortOrderDesc,
	})

	if err != nil {
		t.Fatalf("failed to list tickets: %v", err)
	}

	if total != 1 {
		t.Fatalf("expected total 1, got %d", total)
	}

	if len(tickets) != 1 {
		t.Fatalf("expected 1 ticket, got %d", len(tickets))
	}

	title := "Updated pipe leak"
	latitude := 55.8
	longitude := 37.7

	updated, err := repo.UpdateTicket(ctx, &models.UpdateTicketInput{
		TicketID:  ticket.ID,
		Title:     &title,
		Latitude:  &latitude,
		Longitude: &longitude,
		UpdatedBy: &ticket.UserID,
	})

	if err != nil {
		t.Fatalf("failed to update ticket: %v", err)
	}

	if updated.Title != title {
		t.Fatalf("expected title %s, got %s", title, updated.Title)
	}

	if updated.Latitude != latitude {
		t.Fatalf("expected latitude %f, got %f", latitude, updated.Latitude)
	}

	if updated.Longitude != longitude {
		t.Fatalf("expected longitude %f, got %f", longitude, updated.Longitude)
	}

}

func TestTicketRepo_UpdateTicket_NonAuthorReturnsPermissionDenied(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)
	otherUserID := uuid.New()
	title := "Malicious update"

	updated, err := repo.UpdateTicket(ctx, &models.UpdateTicketInput{
		TicketID:  ticket.ID,
		Title:     &title,
		UpdatedBy: &otherUserID,
	})

	if updated != nil {
		t.Fatal("expected nil ticket")
	}

	if !errors.Is(err, models.ErrPermissionDenied) {
		t.Fatalf("expected permission denied error, got %v", err)
	}

	stored, err := repo.GetTicketByID(ctx, ticket.ID)

	if err != nil {
		t.Fatalf("failed to get ticket: %v", err)
	}

	if stored.Title == title {
		t.Fatal("expected title to remain unchanged")
	}

}

func TestTicketRepo_CreateTicket_InactiveCategoryReturnsDomainError(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	isActive := false

	_, err := repo.UpdateCategory(ctx, &models.UpdateCategoryInput{
		CategoryID: category.ID,
		IsActive:   &isActive,
	})

	if err != nil {
		t.Fatalf("failed to deactivate category: %v", err)
	}

	ticket, err := repo.CreateTicket(ctx, &models.CreateTicketInput{
		DepartmentID: uuid.New(),
		CategoryID:   category.ID,
		UserID:       uuid.New(),
		Title:        "Pipe leak",
		Description:  "Pipe leak in basement",
		Priority:     models.TicketPriorityMedium,
		Address:      "Main street 1",
		Latitude:     55.7,
		Longitude:    37.6,
	})

	if ticket != nil {
		t.Fatal("expected nil ticket")
	}

	if !errors.Is(err, models.ErrCategoryInactive) {
		t.Fatalf("expected category inactive error, got %v", err)
	}

}

func TestTicketRepo_ChangeTicketStatus_InvalidTransitionReturnsDomainError(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)

	updated, err := repo.ChangeTicketStatus(ctx, &models.ChangeTicketStatusInput{
		TicketID:  ticket.ID,
		NewStatus: models.TicketStatusDone,
		ChangedBy: uuid.New(),
	})

	if updated != nil {
		t.Fatal("expected nil ticket")
	}

	if !errors.Is(err, models.ErrInvalidStatusTransition) {
		t.Fatalf("expected invalid status transition error, got %v", err)
	}

	stored, err := repo.GetTicketByID(ctx, ticket.ID)

	if err != nil {
		t.Fatalf("failed to get ticket: %v", err)
	}

	if stored.Status != models.TicketStatusNew {
		t.Fatalf("expected ticket to remain NEW, got %s", stored.Status)
	}

}

func TestTicketRepo_AssignComplete_CommonFlow(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)
	brigadeID := uuid.New()

	assigned, err := repo.AssignBrigade(ctx, &models.AssignBrigadeInput{
		TicketID:   ticket.ID,
		BrigadeID:  brigadeID,
		AssignedBy: uuid.New(),
	})

	if err != nil {
		t.Fatalf("expected assign to succeed, got %v", err)
	}

	if assigned.BrigadeID == nil || *assigned.BrigadeID != brigadeID {
		t.Fatal("expected assigned brigade")
	}

	if assigned.AssignedAt == nil {
		t.Fatal("expected assigned_at not nil")
	}

	inProgress, err := repo.ChangeTicketStatus(ctx, &models.ChangeTicketStatusInput{
		TicketID:  ticket.ID,
		NewStatus: models.TicketStatusInProgress,
		ChangedBy: uuid.New(),
	})

	if err != nil {
		t.Fatalf("expected in progress transition to succeed, got %v", err)
	}

	if inProgress.Status != models.TicketStatusInProgress {
		t.Fatalf("expected IN_PROGRESS, got %s", inProgress.Status)
	}

	completed, err := repo.CompleteTicket(ctx, &models.CompleteTicketInput{
		TicketID:    ticket.ID,
		CompletedBy: uuid.New(),
	})

	if err != nil {
		t.Fatalf("expected complete to succeed, got %v", err)
	}

	if completed.Status != models.TicketStatusDone {
		t.Fatalf("expected DONE, got %s", completed.Status)
	}

	if completed.CompletedAt == nil {
		t.Fatal("expected completed_at not nil")
	}

}

func TestTicketRepo_AssignBrigade_BusyBrigadeReturnsDomainError(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})
	category := createTestCategory(t, repo)
	departmentID := uuid.New()
	brigadeID := uuid.New()

	createTicket := func(title string) *models.Ticket {
		t.Helper()

		ticket, err := repo.CreateTicket(ctx, &models.CreateTicketInput{
			DepartmentID: departmentID,
			CategoryID:   category.ID,
			UserID:       uuid.New(),
			Title:        title,
			Description:  "Test incident",
			Priority:     models.TicketPriorityMedium,
			Address:      "Main street 1",
			Latitude:     55.751244,
			Longitude:    37.618423,
		})

		if err != nil {
			t.Fatalf("create ticket: %v", err)
		}

		return ticket
	}

	firstTicket := createTicket("First incident")
	secondTicket := createTicket("Second incident")
	assignedBy := uuid.New()

	if _, err := repo.AssignBrigade(ctx, &models.AssignBrigadeInput{
		TicketID:   firstTicket.ID,
		BrigadeID:  brigadeID,
		AssignedBy: assignedBy,
	}); err != nil {
		t.Fatalf("assign first ticket: %v", err)
	}

	assigned, err := repo.AssignBrigade(ctx, &models.AssignBrigadeInput{
		TicketID:   secondTicket.ID,
		BrigadeID:  brigadeID,
		AssignedBy: assignedBy,
	})

	if assigned != nil {
		t.Fatal("expected no second assignment")
	}

	if !errors.Is(err, models.ErrBrigadeBusy) {
		t.Fatalf("expected brigade busy error, got %v", err)
	}

	stored, err := repo.GetTicketByID(ctx, secondTicket.ID)

	if err != nil {
		t.Fatalf("get second ticket: %v", err)
	}

	if stored.Status != models.TicketStatusNew || stored.BrigadeID != nil {
		t.Fatalf("expected second ticket to remain unassigned, got status=%s brigade_id=%v", stored.Status, stored.BrigadeID)
	}

}

func TestTicketRepo_ChangeTicketStatus_TerminalTicketCannotBeChanged(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)

	_, err := repo.CancelTicket(ctx, &models.CancelTicketInput{
		TicketID:   ticket.ID,
		CanceledBy: uuid.New(),
		Reason:     "duplicate",
	})

	if err != nil {
		t.Fatalf("expected cancel to succeed, got %v", err)
	}

	updated, err := repo.ChangeTicketStatus(ctx, &models.ChangeTicketStatusInput{
		TicketID:  ticket.ID,
		NewStatus: models.TicketStatusAssigned,
		ChangedBy: uuid.New(),
	})

	if updated != nil {
		t.Fatal("expected nil ticket")
	}

	if !errors.Is(err, models.ErrTicketTerminalState) {
		t.Fatalf("expected terminal state error, got %v", err)
	}

	stored, err := repo.GetTicketByID(ctx, ticket.ID)

	if err != nil {
		t.Fatalf("failed to get ticket: %v", err)
	}

	if stored.Status != models.TicketStatusCanceled {
		t.Fatalf("expected ticket to remain CANCELED, got %s", stored.Status)
	}

}

func TestTicketRepo_AssignBrigade_TerminalTicketCannotBeChanged(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	repo := NewRepository(DBPools{Write: db, Read: db})

	category := createTestCategory(t, repo)
	ticket := createTestTicket(t, repo, category.ID)

	_, err := repo.CancelTicket(ctx, &models.CancelTicketInput{
		TicketID:   ticket.ID,
		CanceledBy: uuid.New(),
		Reason:     "not needed",
	})

	if err != nil {
		t.Fatalf("expected cancel to succeed, got %v", err)
	}

	assigned, err := repo.AssignBrigade(ctx, &models.AssignBrigadeInput{
		TicketID:   ticket.ID,
		BrigadeID:  uuid.New(),
		AssignedBy: uuid.New(),
	})

	if assigned != nil {
		t.Fatal("expected nil ticket")
	}

	if !errors.Is(err, models.ErrTicketTerminalState) {
		t.Fatalf("expected terminal state error, got %v", err)
	}

}
