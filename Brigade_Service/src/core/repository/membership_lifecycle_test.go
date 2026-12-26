package repository

import (
	"brigade/models"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMembershipSurvivesTransferAndArchiveAsHistory(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	repo := NewRepository(DBPools{Write: db, Read: db})
	members := NewMemberRepo(db, db)
	ctx := t.Context()
	first := createTestBrigade(t, repo, uuid.New())
	second := createTestBrigade(t, repo, uuid.New())
	user, profile := uuid.New(), uuid.New()

	add := func(team uuid.UUID) (*models.AddBrigadeMemberResult, error) {
		return repo.AddBrigadeMember(ctx, &models.AddBrigadeMemberInput{
			BrigadeID: team,
			UserID:    user,
			ProfileID: &profile,
			Role:      models.BrigadeMemberRoleLead,
		})
	}
	previous, err := add(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := add(second.ID); !errors.Is(err, models.ErrAlreadyExists) {
		t.Fatalf("second active membership = %v; want duplicate", err)
	}

	var transferTime time.Time
	if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&transferTime); err != nil {
		t.Fatal(err)
	}
	transfer := func(at time.Time) {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)

		if err := members.CloseTransferredMemberships(ctx, tx, profile, first.DepartmentID, at); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	transfer(transferTime)
	current, err := add(second.ID)
	if err != nil {
		t.Fatal(err)
	}

	transfer(transferTime)
	active, err := repo.GetBrigadeByUserID(ctx, &models.GetBrigadeByUserIDInput{UserID: user, OnlyActive: true})
	if err != nil || active.Member.ID != current.Member.ID {
		t.Fatalf("membership after replay = %+v, %v", active, err)
	}

	if _, err := repo.ArchiveBrigade(ctx, &models.ArchiveBrigadeInput{ID: second.ID, Reason: "Закрытие участка"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{previous.Member.ID, current.Member.ID} {
		var preserved bool
		if err := db.QueryRow(ctx, `SELECT NOT active AND left_at IS NOT NULL FROM brigade_members WHERE id=$1`, id).Scan(&preserved); err != nil {
			t.Fatal(err)
		}
		if !preserved {
			t.Errorf("member %s was not retained as history", id)
		}
	}

	if _, err := add(second.ID); !errors.Is(err, models.ErrBrigadeUnavailable) {
		t.Fatalf("add to archived brigade = %v; want unavailable", err)
	}
}
