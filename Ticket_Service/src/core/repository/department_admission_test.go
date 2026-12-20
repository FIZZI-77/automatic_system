package repository

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"ticket/models"
)

func TestDepartmentAdmissionReplaysAcceptedExternalRequest(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	var admissionErr error
	repo := NewRepositoryWithAdmission(DBPools{Write: db}, func(context.Context, uuid.UUID) error {
		return admissionErr
	})

	category := createTestCategory(t, repo)
	input := newRequestInput(uuid.New(), category.ID, 55.75, 37.61)
	externalSystem := uuid.New()
	externalID := "accepted-before-archive"
	input.ExternalSystemID = &externalSystem
	input.ExternalID = &externalID

	ctx := t.Context()
	first, err := repo.CreateRequest(ctx, input)
	if err != nil {
		t.Fatal(err)
	}

	admissionErr = models.ErrDepartmentInactive
	replay, err := repo.CreateRequest(ctx, input)
	if err != nil || replay.Request.ID != first.Request.ID || replay.Incident.ID != first.Incident.ID {
		t.Fatalf("accepted request not replayed: %v, %v", replay, err)
	}

	otherID := "new-after-archive"
	input.ExternalID = &otherID
	if _, err := repo.CreateRequest(ctx, input); !errors.Is(err, models.ErrDepartmentInactive) {
		t.Fatalf("new external request after archive: %v", err)
	}

	current, err := repo.GetTicketByID(ctx, first.Request.ID)
	if err != nil || current.ID != first.Request.ID {
		t.Fatalf("existing request not readable: %v, %v", current, err)
	}
}
